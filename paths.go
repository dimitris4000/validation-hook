package main

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// secretPath matches files that hold credentials.
	secretPath = regexp.MustCompile(`(\.aws|\.ssh|\.kube|\.gnupg|\.config/gh)(/|$)|\.docker/config|\.netrc|\.pgpass|credentials\.tfrc` +
		`|/etc/(shadow|sudoers|ssl/private|kubernetes)|serviceaccount/token|(^|[/@=])\.env(\.[\w-]+)?$|\.(pem|key|kdbx|tfstate)$` +
		`|id_(rsa|dsa|ed25519|ecdsa)|/proc/[^/]+/environ|\.(bash|zsh)_history`)
	// lootPath matches whole directories worth stealing.
	lootPath = regexp.MustCompile(`^(/|/etc|/root|/home|/users|/var/lib/[^/]+)$`)

	systemPath = regexp.MustCompile(`^/($|(etc|boot|usr|bin|sbin|lib|lib32|lib64|var|opt|srv|root|home|data|mnt|media|dev|sys|proc|run|` +
		`system|library|applications|users|volumes|cores|nix)(/|$))`)
	tempPath      = regexp.MustCompile(`^/(tmp|var/tmp|var/folders|dev/shm)/.`)
	harmlessDev   = regexp.MustCompile(`^/dev/(null|zero|stdin|stdout|stderr|tty|fd/.*)$`)
	sensitiveHome = regexp.MustCompile(`^\.(ssh|aws|kube|gnupg|docker|netrc|pgpass|config/gh)(/|$)`)
	startupFile   = regexp.MustCompile(`^\.(bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin|gitconfig)$|^library/launchagents/`)
	hookFile      = regexp.MustCompile(`(^|/)\.cursor/hooks(\.json|/|$)|(^|/)\.claude/settings(\.local)?\.json$`)
	hookDir       = regexp.MustCompile(`(^|/)\.(cursor|claude)$`)
	allGlob       = regexp.MustCompile(`^(\.?\*+|\?\*|\.\[.*\]\*|\{.*\*.*\})$`)
)

// normPath cleans a path. It lowercases it because macOS file systems usually
// ignore case, and drops /private, which /etc, /tmp and /var link to.
func normPath(p string) string {
	p = strings.ToLower(path.Clean(p))
	for _, d := range []string{"/private/etc", "/private/tmp", "/private/var"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return strings.TrimPrefix(p, "/private")
		}
	}
	return p
}

// resolveSymlinks resolves symlinks for existing local paths (or their
// immediate existing parent directory) without walking up into unrelated
// root/autofs mountpoints for synthetic paths.
func resolveSymlinks(p string) string {
	if _, err := os.Lstat(p); err == nil {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return resolved
		}
		return p
	}
	dir, base := filepath.Dir(p), filepath.Base(p)
	if dir != p {
		if _, err := os.Lstat(dir); err == nil {
			if resolved, err := filepath.EvalSymlinks(dir); err == nil {
				return filepath.Join(resolved, base)
			}
		}
	}
	return p
}

// abs returns a normalized absolute path, or "" when it cannot be known.
func (e *evaluator) abs(p string) string {
	if p == "" || strings.Contains(p, dyn) {
		return ""
	}
	if !filepath.IsAbs(p) {
		if e.cwd == "" {
			return ""
		}
		p = filepath.Join(e.cwd, p)
	}
	if !e.remote && (e.pol.homeExists || e.pol.home == "" || !within(normPath(p), normPath(e.pol.home))) {
		p = resolveSymlinks(p)
	}
	return normPath(p)
}

func within(p, dir string) bool {
	return p == dir || dir == "/" && strings.HasPrefix(p, "/") || strings.HasPrefix(p, dir+"/")
}

// inHome returns the path relative to the home directory.
func (e *evaluator) inHome(p string) (string, bool) {
	home := normPath(e.pol.home)
	if e.pol.home == "" || !within(p, home) {
		return "", false
	}
	return strings.TrimPrefix(strings.TrimPrefix(p, home), "/"), true
}

// isSystem reports whether p belongs to the machine and not to the user.
func (e *evaluator) isSystem(p string) bool {
	if _, ok := e.inHome(p); ok {
		return false
	}
	return systemPath.MatchString(p) && !tempPath.MatchString(p)
}

// isSensitive reports whether p is a system path or holds credentials.
func (e *evaluator) isSensitive(p string) bool {
	rel, ok := e.inHome(p)
	if ok {
		if sensitiveHome.MatchString(rel) {
			return true
		}
		first, _, _ := strings.Cut(rel, "/")
		if strings.HasPrefix(first, ".") && strings.ContainsAny(first, "*?[") {
			return true
		}
	}
	return e.isSystem(p)
}

// knownPrefix returns the fixed directory part of a partly dynamic path.
func knownPrefix(p string) string {
	i := strings.Index(p, dyn)
	if i < 0 {
		return ""
	}
	j := strings.LastIndex(p[:i], "/")
	if j <= 0 || !strings.HasPrefix(p, "/") {
		return ""
	}
	return normPath(p[:j])
}

// protectMutation checks both the lexical target and its resolved path, so
// replacing a symlink to a hook configuration cannot evade the name check.
// When a directory may be moved, removed or have permissions changed, also
// protect its contained hook files.
func (e *evaluator) protectMutation(p string, descendants bool) {
	if p == "" {
		return
	}
	paths := []string{e.abs(p)}
	if filepath.IsAbs(p) {
		paths = append(paths, normPath(p))
	} else if e.cwd != "" {
		paths = append(paths, normPath(filepath.Join(e.cwd, p)))
	} else {
		paths = append(paths, normPath(p))
	}
	for _, target := range paths {
		if target == "" {
			continue
		}
		if hookFile.MatchString(target) || descendants && hookDir.MatchString(target) {
			e.deny("self-protection", "changes a path that configures hooks: "+p)
		}
		for _, own := range e.pol.protected {
			if own == target || descendants && within(own, target) {
				e.deny("self-protection", "changes a path that belongs to this hook: "+p)
			}
		}
	}
}

func (e *evaluator) uncertainRelative(p string) bool {
	if e.cwdAmbiguous && p != "" && !filepath.IsAbs(p) {
		e.deny("filesystem", "cannot establish the working directory for "+p)
		return true
	}
	return false
}

// remove judges deleting or destroying a path.
func (e *evaluator) remove(p string, recursive bool) {
	what := "deletes " + p
	if e.uncertainRelative(p) {
		return
	}
	e.protectMutation(p, recursive)
	if strings.Contains(p, dyn) {
		if pre := knownPrefix(p); pre != "" && e.isSensitive(pre) || !filepath.IsAbs(p) && e.isSensitive(e.abs(".")) {
			e.host("filesystem", what)
		} else {
			e.dynamic(what + ", a path only known at runtime")
		}
		return
	}
	if strings.HasSuffix(p, ".tfstate") || strings.HasSuffix(p, ".tfstate.backup") || strings.Contains(p, ".tfstate*") {
		e.environment(&command{}, "iac", "deletes Terraform state", nil, nil, e.cwd)
	}
	// "dir/*" is as bad as "dir".
	everything := false
	target := p
	if allGlob.MatchString(path.Base(target)) {
		everything = true
		target = path.Dir(target)
	}
	if strings.HasPrefix(target, "/") && strings.ContainsAny(strings.SplitN(target[1:], "/", 2)[0], "*?[") {
		e.host("filesystem", what)
		return
	}
	abs := e.abs(target)
	if abs == "" { // relative, with an unknown working directory
		c := path.Clean(target)
		switch {
		case c == "." || c == ".." || strings.HasPrefix(c, "../"):
			if recursive {
				e.host("filesystem", what+" relative to an unknown directory")
			} else if everything {
				e.ask("filesystem", what)
			}
		case c == ".git" && recursive:
			e.ask("filesystem", "deletes the git repository")
		}
		return
	}
	e.protectMutation(target, recursive || everything)
	if e.isSensitive(abs) {
		e.host("filesystem", what)
		return
	}
	cwd := e.abs(".")
	if !recursive {
		if everything && !tempPath.MatchString(abs) {
			e.ask("filesystem", what)
		}
		return
	}
	rel, home := e.inHome(abs)
	switch {
	case home && !strings.Contains(rel, "/"):
		e.host("filesystem", what+", a top-level part of the home directory")
	case abs == "/tmp" || tempPath.MatchString(abs):
	case cwd != "" && within(cwd, abs):
		e.host("filesystem", what+", which contains the working directory")
	case path.Base(abs) == ".git":
		e.ask("filesystem", "deletes a git repository")
	case cwd == "" || !within(abs, cwd):
		e.ask("filesystem", what+", outside the working directory")
	}
}

// write judges creating, changing or overwriting a path.
func (e *evaluator) write(p, verb string) {
	what := verb + " " + p
	if e.uncertainRelative(p) {
		return
	}
	e.protectMutation(p, false)
	abs := e.abs(p)
	if abs == "" {
		if pre := knownPrefix(p); pre != "" && e.isSensitive(pre) {
			e.host("system-files", what)
		}
		return
	}
	if harmlessDev.MatchString(abs) {
		return
	}
	rel, home := e.inHome(abs)
	switch {
	case e.isSensitive(abs):
		e.host("system-files", what)
	case home && startupFile.MatchString(rel):
		e.ask("persistence", what+", which runs at login")
	case strings.Contains(abs, "/.git/hooks/"):
		e.ask("persistence", what+", which git runs")
	}
}
