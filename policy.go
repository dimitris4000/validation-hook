package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Level is a verdict, ordered by severity.
type Level int

const (
	Allow Level = iota
	Ask
	Deny
)

func (l Level) String() string { return [...]string{"allow", "ask", "deny"}[l] }

// Finding is a verdict with its explanation.
type Finding struct {
	Level  Level
	Rule   string
	Reason string
}

// Policy holds configuration shared by all checks.
type Policy struct {
	BlockDynamic bool
	RulesOnly    bool

	home       string
	homeExists bool
	staging    map[string]bool
	prod       map[string]bool
	raw        map[string]bool // whitespace-normalized blocked commands
	argv       map[string]bool // resolved argv of blocked simple commands
	protected  []string        // the hook's own files
}

// NewPolicy builds a policy with an empty blocklist.
func NewPolicy(home, staging, prod string) *Policy {
	set := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, n := range strings.Split(s, ",") {
			if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
				m[n] = true
			}
		}
		return m
	}
	homeExists := false
	if home != "" {
		if _, err := os.Stat(home); err == nil {
			homeExists = true
		}
	}
	return &Policy{home: home, homeExists: homeExists, staging: set(staging), prod: set(prod), raw: map[string]bool{}, argv: map[string]bool{}}
}

// Protect denies changes to one of the hook's own files.
func (p *Policy) Protect(path string) {
	if abs, err := filepath.Abs(path); err == nil {
		p.protected = append(p.protected, normPath(abs), normPath(resolveSymlinks(abs)))
	}
}

// LoadBlocklist indexes a file of blocked commands. Only an entry that is a
// single simple command is matched in other spellings. Parts of compound
// entries are never indexed: "cd / && rm x" must not block "cd /".
func (p *Policy) LoadBlocklist(path string) error {
	cmds, err := readCommands(path)
	if err != nil {
		return err
	}
	if len(cmds) == 0 {
		return fmt.Errorf("blocklist %s is empty", path)
	}
	for _, c := range cmds {
		p.raw[squash(c)] = true
		file, err := parse(c)
		if err != nil || len(file.Stmts) != 1 {
			continue
		}
		s := file.Stmts[0]
		call, ok := s.Cmd.(*syntax.CallExpr)
		if !ok || len(s.Redirs) > 0 || len(call.Args) == 0 {
			continue
		}
		argv, _, _ := peel(newEvaluator(p, "").fields(call.Args))
		if key := argvKey(argv); key != "" {
			p.argv[key] = true
		}
	}
	return nil
}

// Check returns the verdict for one command line.
func (p *Policy) Check(cmd, cwd string) Finding {
	if strings.TrimSpace(cmd) == "" {
		return Finding{}
	}
	e := newEvaluator(p, cwd)
	e.res.listed = p.raw[squash(cmd)]
	e.script(cmd, input{})
	f := e.res.best
	// The blocklist is authoritative, except that an environment-dependent
	// command explicitly aimed at staging stays at ask (unless a separate
	// non-staging command in the script also matched the blocklist).
	if e.res.listed && !p.RulesOnly && f.Level < Deny && (!e.res.staging || e.res.listedNonStaging) {
		return Finding{Deny, "blocklist", "command is in the configured blocklist"}
	}
	return f
}

var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

func anyToken(values []string, set map[string]bool) bool {
	for _, v := range values {
		for _, t := range nonWord.Split(strings.ToLower(v), -1) {
			if set[t] {
				return true
			}
		}
	}
	return false
}

// environment classifies the target of a command. Production wins if it is
// named anywhere. Staging counts only in selectors, which are the values that
// really choose the target. Everything else is treated as production.
func (p *Policy) environment(args, selectors []string) (Level, string) {
	if anyToken(args, p.prod) || anyToken(selectors, p.prod) {
		return Deny, "targets production"
	}
	for _, s := range selectors {
		if strings.Contains(s, dyn) {
			return Deny, "target environment is computed at runtime, treated as production"
		}
	}
	if anyToken(selectors, p.staging) {
		return Ask, "targets staging"
	}
	return Deny, "target environment is unknown, treated as production; name the staging target explicitly (context, profile, host, workspace)"
}

func parse(src string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func argvKey(argv []string) string {
	key := strings.Join(argv, "\x00")
	if strings.Contains(key, dyn) {
		return ""
	}
	return key
}
