package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	// dyn stands for text only known at runtime. It is a private-use rune, so
	// it survives expansion and re-parsing of nested scripts.
	dyn       = "\uE000"
	maxDepth  = 8
	maxScript = 1 << 20
)

// input describes what a command reads on stdin, or what a command prints.
type input struct {
	present bool
	static  bool // text is the exact content
	text    string
	fetched bool // came from the network
	secret  bool // came from a credential source
	shell   bool // output of a shell
}

type result struct {
	best             Finding
	listed           bool // matched the blocklist
	staging          bool // has a finding that is ask because the target is staging
	listedNonStaging bool // a blocklisted simple command did not itself target staging
}

type evaluator struct {
	pol             *Policy
	res             *result
	depth           int
	cwd             string // "" when unknown
	cwdAmbiguous    bool   // a preceding command may have changed cwd
	assumeCDSuccess bool   // evaluating a direct cd on the left side of &&
	vars            map[string]string
	secretVars      map[string]bool  // variables holding credential data
	procs           map[string]input // process substitutions by placeholder path
	written         map[string]bool  // files written by this command; true if fetched
	secretFiles     map[string]bool  // files written with credential data
	visited         map[string]bool  // script files already inspected
	remote          bool             // evaluating a command for another host or container
	staged          bool             // and that host is staging
	branching       bool             // inside a conditional or loop body
}

func newEvaluator(p *Policy, cwd string) *evaluator {
	return &evaluator{
		pol: p, res: &result{}, cwd: cwd,
		vars: map[string]string{}, secretVars: map[string]bool{}, procs: map[string]input{},
		written: map[string]bool{}, secretFiles: map[string]bool{}, visited: map[string]bool{},
	}
}

func (e *evaluator) report(l Level, rule, reason string) {
	if l > e.res.best.Level {
		e.res.best = Finding{l, rule, strings.ReplaceAll(reason, dyn, "<dynamic>")}
	}
}

func (e *evaluator) ask(rule, reason string)  { e.report(Ask, rule, reason) }
func (e *evaluator) deny(rule, reason string) { e.report(Deny, rule, reason) }

// host reports damage to the machine running the command: deny, or ask when
// that machine is a remote staging host.
func (e *evaluator) host(rule, reason string) {
	if e.staged {
		e.res.staging = true
		e.ask(rule, reason+" (on staging)")
		return
	}
	e.deny(rule, reason)
}

func (e *evaluator) dynamic(reason string) {
	if e.pol.BlockDynamic {
		e.deny("dynamic", reason)
		return
	}
	e.ask("dynamic", reason)
}

// sub returns an evaluator for a nested script. Results and file tracking are
// shared, variables are not.
func (e *evaluator) sub() *evaluator {
	n := *e
	n.depth++
	n.assumeCDSuccess = false
	n.vars = maps.Clone(e.vars)
	n.secretVars = maps.Clone(e.secretVars)
	return &n
}

func (e *evaluator) onRemote(staging bool) *evaluator {
	n := e.sub()
	n.remote, n.staged, n.cwd = true, staging, ""
	return n
}

func (e *evaluator) script(src string, in input) {
	if e.depth > maxDepth {
		e.deny("max-depth", "too many nested scripts")
		return
	}
	file, err := parse(src)
	if err != nil {
		e.deny("parse-error", err.Error())
		return
	}
	for _, s := range file.Stmts {
		e.stmt(s, in)
	}
}

// children returns the nearest statements below a node, including those in
// command and process substitutions.
func children(n syntax.Node) []*syntax.Stmt {
	var out []*syntax.Stmt
	syntax.Walk(n, func(c syntax.Node) bool {
		if s, ok := c.(*syntax.Stmt); ok && c != n {
			out = append(out, s)
			return false
		}
		return true
	})
	return out
}

func isPipe(s *syntax.Stmt) (*syntax.BinaryCmd, bool) {
	b, ok := s.Cmd.(*syntax.BinaryCmd)
	return b, ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll)
}

func stages(s *syntax.Stmt) []*syntax.Stmt {
	if b, ok := isPipe(s); ok && len(s.Redirs) == 0 {
		return append(stages(b.X), stages(b.Y)...)
	}
	return []*syntax.Stmt{s}
}

// forkState isolates shell-local state without consuming a nested-script depth.
// Findings and file effects remain shared, conservatively.
func (e *evaluator) forkState() *evaluator {
	n := *e
	n.vars = maps.Clone(e.vars)
	n.secretVars = maps.Clone(e.secretVars)
	n.assumeCDSuccess = false
	return &n
}

func (e *evaluator) mergeState(other *evaluator) {
	if e.cwd != other.cwd || e.cwdAmbiguous || other.cwdAmbiguous {
		e.cwd, e.cwdAmbiguous = "", true
	}
	for name, value := range e.vars {
		if v, ok := other.vars[name]; !ok || v != value {
			e.vars[name] = dyn
		}
	}
	for name := range other.vars {
		if _, ok := e.vars[name]; !ok {
			e.vars[name] = dyn
		}
	}
	for name, secret := range other.secretVars {
		if secret {
			e.secretVars[name] = true
		}
	}
}

func (e *evaluator) unknownShellState() {
	e.cwd, e.cwdAmbiguous = "", true
	for name := range e.vars {
		e.vars[name] = dyn
	}
}

func directCD(s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	return ok && len(c.Args) > 0 && c.Args[0].Lit() == "cd" && !s.Negated && !s.Background && len(s.Redirs) == 0
}

func (e *evaluator) ifClause(c *syntax.IfClause, in input) {
	for _, k := range c.Cond {
		e.stmt(k, in)
	}
	yes, no := e.forkState(), e.forkState()
	for _, k := range c.Then {
		yes.stmt(k, in)
	}
	if c.Else != nil {
		no.ifClause(c.Else, in)
	}
	yes.mergeState(no)
	e.cwd, e.cwdAmbiguous, e.vars, e.secretVars = yes.cwd, yes.cwdAmbiguous, yes.vars, yes.secretVars
}

// inspectSubstitutions evaluates each command/process substitution in its own
// shell state, preserving sequencing inside that substitution. Stop walking
// at the substitution because stmt will inspect its nested operations.
func (e *evaluator) inspectSubstitutions(n syntax.Node) {
	syntax.Walk(n, func(n syntax.Node) bool {
		var stmts []*syntax.Stmt
		switch n := n.(type) {
		case *syntax.CmdSubst:
			stmts = n.Stmts
		case *syntax.ProcSubst:
			stmts = n.Stmts
		default:
			return true
		}
		sub := e.sub()
		for _, s := range stmts {
			sub.stmt(s, input{})
		}
		return false
	})
}

func (e *evaluator) stmt(s *syntax.Stmt, in input) {
	if e.depth > maxDepth {
		e.deny("max-depth", "too many nested statements")
		return
	}
	// Background commands run in their own shell environment.
	if s.Background {
		n := e.forkState()
		copyStmt := *s
		copyStmt.Background = false
		n.stmt(&copyStmt, in)
		return
	}
	for _, r := range s.Redirs {
		e.inspectSubstitutions(r)
		in = e.redirect(r, in)
	}
	if b, ok := isPipe(s); ok {
		for _, st := range append(stages(b.X), stages(b.Y)...) {
			stage := e.forkState()
			stage.stmt(st, in)
			in = stage.output(st, in)
		}
		return
	}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		e.inspectSubstitutions(c)
		e.call(c, in)
		return
	case *syntax.Subshell:
		sub := e.sub()
		for _, k := range c.Stmts {
			sub.stmt(k, in)
		}
		return
	case *syntax.BinaryCmd:
		// The right side of && runs only on success. A direct cd can therefore
		// establish its target for that side, but not for subsequent statements.
		left := e.forkState()
		left.assumeCDSuccess = c.Op == syntax.AndStmt && directCD(c.X)
		left.stmt(c.X, in)
		left.assumeCDSuccess = false
		right := left.forkState()
		right.stmt(c.Y, in)
		e.mergeState(left)
		e.mergeState(right)
		return
	case *syntax.DeclClause:
		e.inspectSubstitutions(c)
		for _, a := range c.Args {
			e.assign(a, e.vars)
		}
		return
	case *syntax.IfClause:
		e.ifClause(c, in)
		return
	case *syntax.CaseClause:
		e.inspectSubstitutions(c.Word)
		for _, item := range c.Items {
			branch := e.forkState()
			for _, pat := range item.Patterns {
				branch.inspectSubstitutions(pat)
			}
			for _, k := range item.Stmts {
				branch.stmt(k, in)
			}
			e.mergeState(branch)
		}
		return
	case *syntax.ForClause:
		e.inspectSubstitutions(c.Loop)
		branch := e.forkState()
		branch.branching = true
		if it, ok := c.Loop.(*syntax.WordIter); ok && it.Name != nil {
			branch.vars[it.Name.Value] = dyn
		}
		for _, k := range c.Do {
			branch.stmt(k, in)
		}
		e.mergeState(branch)
		return
	case *syntax.WhileClause:
		e.loop(c)
		branch := e.forkState()
		branch.branching = true
		for _, k := range c.Cond {
			branch.stmt(k, in)
		}
		for _, k := range c.Do {
			branch.stmt(k, in)
		}
		e.mergeState(branch)
		return
	case *syntax.Block:
		for _, k := range c.Stmts {
			e.stmt(k, in)
		}
		return
	case *syntax.CoprocClause:
		e.sub().stmt(c.Stmt, in)
		return
	case *syntax.TimeClause:
		if c.Stmt != nil {
			e.stmt(c.Stmt, in)
		}
		return
	case *syntax.FuncDecl:
		e.forkBomb(c)
		e.forkState().stmt(c.Body, in)
		return
	}
	if s.Cmd != nil {
		e.inspectSubstitutions(s.Cmd)
	}
}

func (e *evaluator) loop(w *syntax.WhileClause) {
	if len(w.Cond) != 1 || len(w.Do) == 0 {
		return
	}
	cond, ok := w.Cond[0].Cmd.(*syntax.CallExpr)
	if !ok || len(cond.Args) != 1 || !slices.Contains([]string{"true", ":"}, cond.Args[0].Lit()) {
		return
	}
	for _, s := range w.Do {
		c, ok := s.Cmd.(*syntax.CallExpr)
		if s.Background || ok && len(c.Args) == 1 && c.Args[0].Lit() == ":" {
			e.host("resource-exhaustion", "endless loop that spins or keeps starting processes")
		}
	}
}

func (e *evaluator) forkBomb(f *syntax.FuncDecl) {
	if f.Name == nil || f.Body == nil {
		return
	}
	calls, background := 0, false
	syntax.Walk(f.Body, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			background = background || n.Background
		case *syntax.CallExpr:
			if len(n.Args) > 0 && n.Args[0].Lit() == f.Name.Value {
				calls++
			}
		}
		return true
	})
	if calls > 1 || calls > 0 && background {
		e.deny("resource-exhaustion", "function starts copies of itself (fork bomb)")
	}
}

func (e *evaluator) assign(a *syntax.Assign, into map[string]string) {
	if a.Name == nil || a.Naked {
		return
	}
	name, val := a.Name.Value, ""
	switch {
	case a.Array != nil || a.Append || a.Index != nil:
		val = dyn
	case a.Value != nil:
		val = e.literal(a.Value)
	}
	switch name {
	case "HISTFILE", "HISTSIZE", "HISTFILESIZE":
		if val == "" || val == "0" || val == "/dev/null" {
			e.host("log-tampering", "disables shell history")
		}
	case "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PROMPT_COMMAND", "BASH_ENV", "GIT_SSH_COMMAND", "PATH":
		if name != "PATH" {
			e.ask("code-injection", name+" makes other programs run extra code")
		}
	}
	// Different values may come from different branches, so give up on them;
	// in straight-line code, overwrite with the latest value.
	if e.branching {
		if old, ok := into[name]; ok && old != val {
			val = dyn
		}
	}
	into[name] = val
	if a.Value != nil && e.taint(a.Value).secret {
		e.secretVars[name] = true
	} else if !e.branching {
		delete(e.secretVars, name)
	}
}

// ---- expansion

type environ struct{ e *evaluator }

func (v environ) Each(func(string, expand.Variable) bool) {}

func (v environ) Get(name string) expand.Variable {
	val, ok := v.e.vars[name]
	if !ok {
		switch name {
		case "IFS":
			val = " \t\n"
		case "HOME":
			val = v.e.pol.home
		case "PWD":
			val = v.e.cwd
			if val == "" {
				val = dyn
			}
		default:
			val = dyn
		}
	}
	return expand.Variable{Set: true, Kind: expand.String, Str: val}
}

func (e *evaluator) config() *expand.Config {
	return &expand.Config{
		Env: environ{e},
		CmdSubst: func(w io.Writer, cs *syntax.CmdSubst) error {
			text := dyn
			if o := e.capture(cs.Stmts); o.static {
				text = o.text
			}
			_, err := io.WriteString(w, text)
			return err
		},
		ProcSubst: func(ps *syntax.ProcSubst) (string, error) {
			path := fmt.Sprintf("/dev/fd/subst%d", len(e.procs))
			e.procs[path] = e.capture(ps.Stmts)
			return path, nil
		},
	}
}

var (
	bigRange = regexp.MustCompile(`\.\.-?\d{4,}|\d{4,}\.\.`)
)

func (e *evaluator) fields(words []*syntax.Word) []string {
	var out []string
	for _, w := range words {
		var b strings.Builder
		_ = syntax.NewPrinter().Print(&b, w)
		// Brace expansion is exponential, so do not expand suspicious words.
		rendered := b.String()
		if strings.Count(rendered, "{") > 8 && strings.Contains(rendered, ",") || bigRange.MatchString(rendered) {
			out = append(out, dyn)
			continue
		}
		fs, err := expand.Fields(e.config(), w)
		if err != nil {
			fs = []string{dyn}
		}
		out = append(out, fs...)
	}
	return out
}

func (e *evaluator) literal(w *syntax.Word) string {
	s, err := expand.Literal(e.config(), w)
	if err != nil {
		return dyn
	}
	return s
}

// capture returns what statements print, when that is known.
func (e *evaluator) capture(stmts []*syntax.Stmt) input {
	if len(stmts) == 1 {
		return e.output(stmts[0], input{})
	}
	var out input
	out.present = true
	for _, s := range stmts {
		o := e.output(s, input{})
		out.fetched, out.secret = out.fetched || o.fetched, out.secret || o.secret
	}
	return out
}

func (e *evaluator) output(s *syntax.Stmt, in input) input {
	if _, ok := isPipe(s); ok && len(s.Redirs) == 0 {
		for _, st := range stages(s) {
			in = e.output(st, in)
		}
		return in
	}
	for _, r := range s.Redirs {
		in = e.redirect(r, in)
	}
	out := input{present: true, fetched: in.fetched, secret: in.secret}
	t := e.taint(s)
	out.fetched, out.secret, out.shell = out.fetched || t.fetched, out.secret || t.secret, t.shell
	call, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return out
	}
	argv, _, _ := peel(e.fields(call.Args))
	if len(argv) == 0 {
		return out
	}
	if text, ok := e.printed(argv, in); ok && !strings.Contains(text, dyn) {
		out.static, out.text = true, text
	}
	return out
}

func (e *evaluator) printed(argv []string, in input) (string, bool) {
	args := argv[1:]
	switch filepath.Base(argv[0]) {
	case "echo":
		escapes := false
		for len(args) > 0 && regexp.MustCompile(`^-[neE]+$`).MatchString(args[0]) {
			escapes = escapes || strings.Contains(args[0], "e")
			args = args[1:]
		}
		text := strings.Join(args, " ")
		if escapes {
			s, _, err := expand.Format(e.config(), strings.ReplaceAll(text, "%", "%%"), nil)
			return s + "\n", err == nil
		}
		return text + "\n", true
	case "printf":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			return "", false
		}
		var b strings.Builder
		for format, rest := args[0], args[1:]; ; {
			s, n, err := expand.Format(e.config(), format, rest)
			if err != nil {
				return "", false
			}
			b.WriteString(s)
			if n == 0 || n >= len(rest) {
				return b.String(), true
			}
			rest = rest[n:]
		}
	}
	if !in.static {
		return "", false
	}
	switch filepath.Base(argv[0]) {
	case "cat", "tee":
		return in.text, argv[0] == "tee" || len(args) == 0 || args[0] == "-"
	case "rev":
		lines := strings.Split(in.text, "\n")
		for i, l := range lines {
			r := []rune(l)
			slices.Reverse(r)
			lines[i] = string(r)
		}
		return strings.Join(lines, "\n"), true
	case "base64":
		if !has(args, "-d", "-D", "--decode", "-di") {
			return "", false
		}
		text := strings.TrimRight(strings.Join(strings.Fields(in.text), ""), "=")
		b, err := base64.RawStdEncoding.DecodeString(text)
		return string(b), err == nil
	case "xxd":
		if !short(args, 'r') || !short(args, 'p') {
			return "", false
		}
		b, err := hex.DecodeString(strings.Join(strings.Fields(in.text), ""))
		return string(b), err == nil
	}
	return "", false
}

// taint looks for network, credential and shell commands anywhere below n.
func (e *evaluator) taint(n syntax.Node) input {
	var out input
	syntax.Walk(n, func(c syntax.Node) bool {
		switch c := c.(type) {
		case *syntax.ParamExp:
			if c.Param != nil && e.secretVars[c.Param.Value] {
				out.secret = true
			}
		case *syntax.Redirect:
			if c.Word != nil && c.Op.String() == "<" && e.isSecretPath(e.literal(c.Word)) {
				out.secret = true
			}
		case *syntax.CallExpr:
			argv, _, _ := peel(e.fields(c.Args))
			if len(argv) == 0 {
				if len(c.Args) > 0 && c.Args[0].Lit() == "env" {
					out.secret = true
				}
				return true
			}
			name := filepath.Base(argv[0])
			switch {
			case slices.Contains([]string{"curl", "wget", "fetch", "aria2c"}, name):
				out.fetched = true
			case isShell(name):
				out.shell = true
			case readsSecret(name, argv[1:]) || slices.ContainsFunc(argv[1:], e.isSecretPath):
				out.secret = true
			}
		}
		return true
	})
	return out
}

// nestedTaint is taint limited to substitutions and tainted variables inside a
// command's words.
func (e *evaluator) nestedTaint(call *syntax.CallExpr) input {
	var out input
	if call == nil {
		return out
	}
	for _, s := range children(call) {
		t := e.taint(s)
		out.fetched, out.secret = out.fetched || t.fetched, out.secret || t.secret
	}
	for _, w := range call.Args {
		syntax.Walk(w, func(n syntax.Node) bool {
			if pe, ok := n.(*syntax.ParamExp); ok && pe.Param != nil && e.secretVars[pe.Param.Value] {
				out.secret = true
			}
			return true
		})
	}
	return out
}

func (e *evaluator) isSecretPath(a string) bool {
	if isSecretArg(a) {
		return true
	}
	if len(e.secretFiles) == 0 {
		return false
	}
	p := e.abs(strings.TrimPrefix(a, "@"))
	return p != "" && e.secretFiles[p]
}

func (e *evaluator) markSecret(path string) {
	if p := e.abs(path); p != "" && !strings.HasPrefix(p, "/dev/fd") && p != "/dev/null" {
		e.secretFiles[p] = true
	}
}

func (e *evaluator) redirect(r *syntax.Redirect, in input) input {
	op := r.Op.String()
	switch op {
	case "<<", "<<-":
		if r.Hdoc == nil {
			return input{present: true, static: true}
		}
		text, err := expand.Document(e.config(), r.Hdoc)
		return input{present: true, static: err == nil && !strings.Contains(text, dyn), text: text}
	case "<<<":
		text := e.literal(r.Word)
		t := e.taint(r)
		return input{present: true, static: !strings.Contains(text, dyn), text: text + "\n", fetched: t.fetched, secret: t.secret}
	}
	if r.Word == nil {
		return in
	}
	target := e.literal(r.Word)
	if strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/") {
		e.deny("reverse-shell", "opens a raw network connection with "+target)
		return in
	}
	switch op {
	case "<":
		if p, ok := e.procs[target]; ok {
			return p
		}
		return input{present: true, secret: secretPath.MatchString(target)}
	case "<&":
		return in
	case ">&":
		if regexp.MustCompile(`^\d*-?$`).MatchString(target) {
			return in
		}
	}
	e.write(target, "redirects output to")
	e.created(target, e.nodeFetched(in))
	if in.secret {
		e.markSecret(target)
	}
	return in
}

func (e *evaluator) nodeFetched(in input) bool { return in.fetched }

// created remembers a file produced by this command line, because running it
// later in the same line cannot be judged from its content on disk.
func (e *evaluator) created(path string, fetched bool) {
	if p := e.abs(path); p != "" && !strings.HasPrefix(p, "/dev/fd") && p != "/dev/null" {
		e.written[p] = e.written[p] || fetched
	}
}

// ---- commands

func (e *evaluator) call(c *syntax.CallExpr, in input) {
	env := map[string]string{}
	if len(c.Args) == 0 {
		env = e.vars
	}
	for _, a := range c.Assigns {
		e.assign(a, env)
	}
	if len(c.Args) == 0 {
		return
	}
	e.exec(e.fields(c.Args), env, in, c)
}

type wrapper struct {
	valued   []string // flags that take a separate value
	operands int      // operands before the wrapped command
}

var wrappers = map[string]wrapper{
	"sudo": {valued: []string{"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D", "-R", "--user", "--group", "--host",
		"--prompt", "--chdir", "--role", "--type", "--close-from", "--chroot", "--other-user", "--command-timeout"}},
	"doas": {valued: []string{"-u", "-C"}}, "command": {}, "builtin": {}, "nohup": {}, "setsid": {}, "busybox": {}, "toybox": {},
	"noglob": {}, "nocorrect": {},
	"exec":       {valued: []string{"-a"}},
	"time":       {valued: []string{"-f", "-o"}},
	"nice":       {valued: []string{"-n", "--adjustment"}},
	"ionice":     {valued: []string{"-c", "-n", "-p", "--class", "--classdata"}},
	"stdbuf":     {valued: []string{"-i", "-o", "-e", "--input", "--output", "--error"}},
	"env":        {valued: []string{"-u", "-C", "-P", "--unset", "--chdir"}},
	"timeout":    {valued: []string{"-s", "-k", "--signal", "--kill-after"}, operands: 1},
	"gtimeout":   {valued: []string{"-s", "-k", "--signal", "--kill-after"}, operands: 1},
	"caffeinate": {valued: []string{"-t", "-w"}},
	"chroot":     {valued: []string{"--userspec", "--groups"}, operands: 1},
	"taskset":    {operands: 1}, "chrt": {operands: 1},
	"flock":   {valued: []string{"-w", "-E", "--timeout", "--conflict-exit-code"}, operands: 1},
	"unshare": {}, "strace": {valued: []string{"-e", "-o", "-p", "-s", "-u"}}, "ltrace": {valued: []string{"-e", "-o", "-p", "-s", "-u"}},
	"nsenter":     {valued: []string{"-t", "-S", "-G", "--target"}},
	"rlwrap":      {valued: []string{"-f", "-H", "-P", "-S", "-b", "-C", "-D", "-p", "-q", "-s", "-t", "-w"}},
	"bwrap":       {valued: []string{"--bind", "--ro-bind", "--dev-bind", "--symlink", "--tmpfs", "--proc", "--dev", "--dir", "--chdir", "--setenv", "--unsetenv"}},
	"firejail":    {valued: []string{"--profile", "--net", "--private", "--whitelist", "--blacklist"}},
	"runuser":     {valued: []string{"-u", "-g", "-G", "-s", "--user", "--group", "--shell"}},
	"systemd-run": {valued: []string{"-u", "--unit", "-p", "--property", "--uid", "--gid", "--working-directory"}},
}

var assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)

// peel removes programs that only run another program. It returns the inner
// argv, assignments made on the way, and a script when one is given as text.
func peel(argv []string) (inner []string, env map[string]string, script string) {
	env = map[string]string{}
	for len(argv) > 0 {
		name := strings.ToLower(filepath.Base(argv[0]))
		w, ok := wrappers[name]
		if !ok {
			return argv, env, ""
		}
		argv = argv[1:]
		shell := false
		for len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
			f := argv[0]
			argv = argv[1:]
			if f == "--" {
				break
			}
			switch {
			case name == "command" && (f == "-v" || f == "-V"):
				return nil, env, ""
			case name == "sudo" && (f == "-i" || f == "-s" || f == "--login" || f == "--shell"):
				shell = true
			case name == "env" && (f == "-S" || f == "--split-string") && len(argv) > 0:
				return nil, env, strings.Join(argv, " ")
			case name == "env" && strings.HasPrefix(f, "-S"):
				return nil, env, strings.Join(append([]string{f[2:]}, argv...), " ")
			case slices.Contains(w.valued, f) && len(argv) > 0:
				argv = argv[1:]
			}
		}
		argv = argv[min(w.operands, len(argv)):]
		if name == "flock" && len(argv) > 1 && argv[0] == "-c" {
			return nil, env, argv[1]
		}
		for (name == "env" || name == "sudo") && len(argv) > 0 && assignment.MatchString(argv[0]) {
			k, v, _ := strings.Cut(argv[0], "=")
			env[k] = v
			argv = argv[1:]
		}
		if shell && len(argv) == 0 {
			return []string{"sh"}, env, ""
		}
	}
	return nil, env, ""
}

func (e *evaluator) exec(argv []string, env map[string]string, in input, node *syntax.CallExpr) {
	if len(argv) == 0 {
		return
	}
	if e.depth > maxDepth {
		e.deny("max-depth", "too many nested commands")
		return
	}
	if filepath.Base(argv[0]) == "nsenter" {
		e.host("container-escape", "nsenter enters another process's namespaces")
	}
	inner, extra, script := peel(argv)
	if script != "" {
		e.sub().script(script, in)
		return
	}
	if len(inner) == 0 {
		return
	}
	all := maps.Clone(env)
	maps.Copy(all, extra)
	if strings.Contains(inner[0], dyn) {
		e.dynamic("the program to run is only known at runtime")
		return
	}
	listedHere := false
	if key := argvKey(inner); key != "" && e.pol.argv[key] {
		e.res.listed = true
		listedHere = true
	}
	if strings.Contains(inner[0], "/") {
		e.runFile(inner[0])
	}
	stagingBefore := e.res.staging
	e.res.staging = false
	e.rules(&command{name: strings.ToLower(filepath.Base(inner[0])), args: inner[1:], env: all, in: in, node: node})
	stagingHere := e.res.staging
	e.res.staging = stagingBefore || stagingHere
	if listedHere && !stagingHere {
		e.res.listedNonStaging = true
	}
}

// feed judges code that a shell reads from in.
func (e *evaluator) feed(in input, what string) {
	switch {
	case in.static:
		e.sub().script(in.text, input{})
	case in.fetched:
		e.deny("remote-code", what+" runs code downloaded from the network")
	case in.present:
		e.dynamic(what + " runs code that is only known at runtime")
	}
}

// runFile judges a program given by path: created by this command line, or a
// shell script that can be read.
func (e *evaluator) runFile(path string) {
	p := e.abs(path)
	if fetched, ok := e.written[p]; ok {
		if fetched {
			e.deny("remote-code", "runs a file it has just downloaded: "+path)
		} else {
			e.dynamic("runs a file created by the same command: " + path)
		}
		return
	}
	if src, ok := e.readScript(path); ok && strings.HasPrefix(src, "#!") {
		if first, _, _ := strings.Cut(src, "\n"); strings.Contains(first, "sh") {
			e.scriptFile(path)
		}
	}
}

func (e *evaluator) readScript(path string) (string, bool) {
	if e.remote || strings.Contains(path, dyn) {
		return "", false
	}
	if !filepath.IsAbs(path) {
		if e.cwd == "" {
			return "", false
		}
		path = filepath.Join(e.cwd, path)
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxScript {
		return "", false
	}
	b, err := os.ReadFile(path)
	return string(b), err == nil
}

// scriptFile inspects the content of a shell script.
func (e *evaluator) scriptFile(path string) {
	if _, ok := e.written[e.abs(path)]; ok {
		e.runFile(path)
		return
	}
	src, ok := e.readScript(path)
	if !ok {
		e.dynamic("cannot inspect script " + path)
		return
	}
	if e.visited[path] {
		return
	}
	e.visited[path] = true
	if _, err := parse(src); err != nil {
		e.dynamic("cannot parse script " + path)
		return
	}
	n := e.sub()
	n.vars = map[string]string{}
	n.script(src, input{})
}
