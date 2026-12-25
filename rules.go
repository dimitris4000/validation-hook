package main

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// command is a resolved simple command, without wrappers such as sudo.
type command struct {
	name string
	args []string
	env  map[string]string
	in   input
	node *syntax.CallExpr // nil when built from text
}

// ---- argument helpers

// has reports whether a flag is present, as "flag" or "flag=value".
func has(args []string, flags ...string) bool {
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		if slices.Contains(flags, a) || strings.HasPrefix(a, "-") && slices.Contains(flags, name) {
			return true
		}
	}
	return false
}

// short reports whether a one-letter flag is present, alone or in a cluster.
func short(args []string, letter byte) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, letter) > 0 {
			return true
		}
	}
	return false
}

// values returns the values of flags: "--f v", "--f=v" and "-fv".
func values(args []string, flags ...string) []string {
	var out []string
	for i, a := range args {
		for _, f := range flags {
			switch {
			case a == f:
				if i+1 < len(args) {
					out = append(out, args[i+1])
				}
			case strings.HasPrefix(a, f+"="):
				out = append(out, a[len(f)+1:])
			case len(f) == 2 && strings.HasPrefix(a, f) && !strings.HasPrefix(a, "--"):
				out = append(out, a[2:])
			}
		}
	}
	return out
}

// operands returns arguments that are not flags or values of the given flags.
func operands(args []string, valued ...string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(out, args[i+1:]...)
		case len(a) > 1 && a[0] == '-':
			if slices.Contains(valued, a) {
				i++
			}
		default:
			out = append(out, a)
		}
	}
	return out
}

func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

func oneOf(s string, list string) bool { return slices.Contains(strings.Fields(list), s) }

func anyOf(items []string, list string) bool {
	return slices.ContainsFunc(items, func(s string) bool { return oneOf(s, list) })
}

func isShell(name string) bool { return oneOf(name, "sh bash dash zsh ash ksh mksh fish rbash") }

// environment reports an action whose verdict depends on where it lands.
// flags and vars name what selects the target; extra adds explicit targets.
func (e *evaluator) environment(c *command, rule, reason string, flags, vars []string, extra ...string) {
	l, why := e.target(c, flags, vars, extra...)
	if l == Ask {
		e.res.staging = true
	}
	e.report(l, rule, reason+"; "+why)
}

func (e *evaluator) target(c *command, flags, vars []string, extra ...string) (Level, string) {
	sel := values(c.args, flags...)
	for _, v := range vars {
		if val, ok := c.env[v]; ok {
			sel = append(sel, val)
		} else if val, ok := e.vars[v]; ok {
			sel = append(sel, val)
		}
	}
	for _, x := range extra {
		if x != "" {
			sel = append(sel, x)
		}
	}
	if len(sel) == 0 && e.staged && !anyToken(c.args, e.pol.prod) {
		return Ask, "runs on a staging host"
	}
	return e.pol.environment(c.args, sel)
}

// ---- dispatch

func (e *evaluator) rules(c *command) {
	switch n := c.name; {
	case isShell(n):
		e.shell(c)
	case oneOf(n, "eval source ."):
		e.evalSource(c)
	case oneOf(n, "perl ruby node nodejs php osascript lua deno bun") || strings.HasPrefix(n, "python"):
		e.interpreter(c)
	case oneOf(n, "xargs find fd parallel watch ssh su tmux screen script ansible ansible-playbook salt pdsh clush parallel-ssh pssh"):
		e.runners(c)
	case oneOf(n, "kubectl oc k helm flux argocd terraform tofu terragrunt aws gcloud gsutil az docker podman nerdctl docker-compose crictl ctr"):
		e.infra(c)
	case oneOf(n, "psql mysql mariadb sqlcmd clickhouse-client cqlsh mongo mongosh redis-cli sqlite3 dropdb dropuser mysqladmin pg_ctl "+
		"rabbitmqctl etcdctl consul vault zkcli.sh") || strings.HasPrefix(n, "kafka-"):
		e.datastores(c)
	case oneOf(n, "git gh"):
		e.forge(c)
	case oneOf(n, "curl wget nc ncat netcat socat telnet scp rsync sftp ftp dig nslookup host openssl http https"):
		e.network(c)
	default:
		e.system(c)
	}
}

// ---- code execution

func (e *evaluator) shell(c *command) {
	if e.nestedTaint(c.node).fetched {
		e.deny("remote-code", c.name+" runs code downloaded from the network")
	}
	text := false
	for i := 0; i < len(c.args); i++ {
		a := c.args[i]
		switch {
		case oneOf(a, "-o +o -O +O --rcfile --init-file"):
			i++
		case a == "-":
		case strings.HasPrefix(a, "--") || strings.HasPrefix(a, "+"):
		case strings.HasPrefix(a, "-"):
			text = text || strings.Contains(a, "c")
			if strings.HasSuffix(a, "o") {
				i++
			}
		case text:
			e.sub().script(a, c.in)
			return
		default:
			if p, ok := e.procs[a]; ok {
				e.feed(p, c.name)
			} else if a == "/dev/stdin" {
				e.feed(c.in, c.name)
			} else {
				e.scriptFile(a)
			}
			return
		}
	}
	e.feed(c.in, c.name)
}

func (e *evaluator) evalSource(c *command) {
	defer e.unknownShellState()
	if e.nestedTaint(c.node).fetched {
		e.deny("remote-code", c.name+" runs code downloaded from the network")
	}
	if len(c.args) == 0 {
		return
	}
	if c.name == "eval" {
		e.sub().script(strings.Join(c.args, " "), c.in)
		return
	}
	if p, ok := e.procs[c.args[0]]; ok {
		e.feed(p, c.name)
		return
	}
	if c.args[0] == "/dev/stdin" {
		e.feed(c.in, c.name)
		return
	}
	e.scriptFile(c.args[0])
}

var (
	codeSocket = regexp.MustCompile(`(?is)socket.*(dup2|subprocess|exec|/bin/)|TCPSocket.*exec`)
	codeFetch  = regexp.MustCompile(`(?is)(exec|eval)\b.*(urlopen|urllib|requests\.|https?://)`)
	codeRisky  = regexp.MustCompile(`(?i)rmtree|unlink|os\.(remove|system|popen|exec|kill)|subprocess|child_process|\bexec\b|\bsystem\b|\bspawn|rmSync|rm_rf|fs\.rm\b|__import__|do shell script|open\([^)]*(?:mode\s*=\s*)?['"][wa]b?\+?['"]|write_text|write_bytes|writeFile|` + "`")
)

func (e *evaluator) code(c *command, src string) {
	switch {
	case codeSocket.MatchString(src):
		e.deny("reverse-shell", c.name+" code connects a socket to a shell")
	case codeFetch.MatchString(src):
		e.deny("remote-code", c.name+" code runs downloaded code")
	case codeRisky.MatchString(src) || strings.Contains(src, dyn):
		e.dynamic(c.name + " code changes files, runs programs or is computed at runtime")
	}
}

func (e *evaluator) interpreter(c *command) {
	if e.nestedTaint(c.node).fetched {
		e.deny("remote-code", c.name+" runs code downloaded from the network")
	}
	flags := []string{"-e", "-E", "--eval", "-p", "--print"}
	switch {
	case strings.HasPrefix(c.name, "python"):
		flags = []string{"-c"}
	case c.name == "php":
		flags = []string{"-r"}
	case c.name == "perl":
		flags = []string{"-e", "-E", "-ne", "-pe", "-pie", "-lne", "-lane", "-nle"}
	}
	found := false
	for _, src := range values(c.args, flags...) {
		found = true
		e.code(c, src)
	}
	if strings.HasPrefix(c.name, "python") {
		for i, a := range c.args {
			if a == "-m" && i+1 < len(c.args) {
				mod, rest := c.args[i+1], c.args[i+2:]
				switch {
				case mod == "pip" || strings.HasPrefix(mod, "pip."):
					e.sub().exec(append([]string{"pip"}, rest...), c.env, c.in, c.node)
				case oneOf(mod, "http.server SimpleHTTPServer CGIHTTPServer smtpd"):
					e.ask("network", "python -m "+mod+" starts a network server")
				case oneOf(mod, "pdb webbrowser"):
					e.dynamic("python -m " + mod + " can run arbitrary actions")
				}
				return
			}
		}
	}
	files := operands(c.args, append(flags, "-m", "-W", "-X", "-I", "-r")...)
	if oneOf(c.name, "perl ruby") && short(c.args, 'i') {
		for _, f := range files {
			e.write(f, "edits")
		}
	}
	if found || has(c.args, "--version", "-V", "-v", "--help") {
		return
	}
	if len(files) > 0 && files[0] != "-" {
		if p, ok := e.procs[files[0]]; ok {
			c.in = p
		} else {
			if _, ok := e.written[e.abs(files[0])]; ok {
				e.runFile(files[0])
			}
			return
		}
	}
	switch {
	case c.in.static:
		e.code(c, c.in.text)
	case c.in.fetched:
		e.deny("remote-code", c.name+" runs code downloaded from the network")
	case c.in.present:
		e.dynamic(c.name + " runs code that is only known at runtime")
	}
}

// runners handles programs that run other commands, here or elsewhere.
func (e *evaluator) runners(c *command) {
	switch c.name {
	case "xargs":
		e.xargs(c)
	case "find", "fd":
		e.find(c)
	case "parallel":
		e.dynamic("parallel builds commands at runtime")
		if rest := operands(c.args, "-j", "--jobs", "-a", "--arg-file"); len(rest) > 0 {
			e.sub().exec(append(rest, dyn), c.env, input{}, nil)
		}
	case "watch":
		e.sub().script(strings.Join(operands(c.args, "-n", "--interval"), " "), input{})
	case "su":
		for _, sc := range values(c.args, "-c", "--command") {
			e.sub().script(sc, c.in)
		}
	case "tmux":
		ops := operands(c.args, "-L", "-S", "-f", "-t", "-s", "-n", "-c", "-x", "-y", "-e")
		if len(ops) >= 2 && oneOf(ops[0], "new new-session neww new-window splitw split-window run run-shell respawn-pane respawnp") {
			e.sub().script(strings.Join(ops[1:], " "), input{})
		}
	case "screen":
		ops := operands(c.args, "-S", "-c", "-h", "-L", "-Logfile", "-s", "-t", "-T")
		if len(ops) > 0 {
			e.sub().exec(ops, c.env, input{}, nil)
		}
	case "script":
		if cmds := values(c.args, "-c", "--command"); len(cmds) > 0 {
			for _, sc := range cmds {
				e.sub().script(sc, c.in)
			}
		} else if ops := operands(c.args, "-t", "-F"); len(ops) > 1 {
			e.sub().exec(ops[1:], c.env, input{}, nil)
		}
	case "ssh":
		if v := strings.ToLower(strings.Join(values(c.args, "-o"), " ")); strings.Contains(v, "command") {
			e.ask("code-injection", "ssh option runs a local command")
		}
		valued := strings.Fields("-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w")
		i := 0
		for i < len(c.args) && strings.HasPrefix(c.args[i], "-") {
			if slices.Contains(valued, c.args[i]) {
				i++
			}
			i++
		}
		if i >= len(c.args) {
			return
		}
		host, rest := c.args[i], c.args[i+1:]
		if _, h, ok := strings.Cut(host, "@"); ok {
			host = h
		}
		e.exfil(c, "ssh")
		l, _ := e.pol.environment([]string{host}, []string{host})
		r := e.onRemote(l == Ask)
		if len(rest) > 0 {
			r.script(strings.Join(rest, " "), c.in)
		} else {
			r.feed(c.in, "ssh")
		}
	default:
		e.fleet(c)
	}
}

func (e *evaluator) xargs(c *command) {
	valued := []string{"-n", "-I", "-J", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S", "--max-args", "--max-procs", "--delimiter", "--arg-file"}
	i := 0
	for i < len(c.args) && strings.HasPrefix(c.args[i], "-") {
		if slices.Contains(valued, c.args[i]) {
			i++
		}
		i++
	}
	if i >= len(c.args) {
		return
	}
	items := []string{dyn}
	if c.in.static {
		items = strings.Fields(c.in.text)
	}
	argv := slices.Clone(c.args[i:])
	if repl := append(values(c.args[:i], "-I"), values(c.args[:i], "-J")...); len(repl) > 0 && repl[0] != "" {
		for _, item := range items {
			one := slices.Clone(argv)
			for j := range one {
				one[j] = strings.ReplaceAll(one[j], repl[0], item)
			}
			e.sub().exec(one, c.env, input{}, nil)
		}
		return
	}
	argv = append(argv, items...)
	// Downloaded or unknown items used as shell code.
	e.sub().exec(argv, c.env, input{}, nil)
}

func (e *evaluator) find(c *command) {
	var roots []string
	for _, a := range c.args {
		if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
			break
		}
		roots = append(roots, a)
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	filtered := has(c.args, "-name", "-iname", "-path", "-regex", "-mtime", "-mmin", "-size", "-empty")
	del := func() {
		for _, r := range roots {
			if p := e.abs(r); filtered && (p == "" && r == "." || p != "" && p == e.abs(".") && !e.isSensitive(p)) {
				e.ask("filesystem", "find deletes matching files in the working directory")
			} else {
				e.remove(r, true)
			}
		}
	}
	if has(c.args, "-delete") {
		del()
	}
	for i, a := range c.args {
		if !oneOf(a, "-exec -execdir -ok -okdir -x -X --exec --exec-batch") {
			continue
		}
		var argv []string
		for _, w := range c.args[i+1:] {
			if w == ";" || w == "+" {
				break
			}
			argv = append(argv, w)
		}
		inner, _, _ := peel(argv)
		if len(inner) > 0 && oneOf(command{name: inner[0]}.base(), "rm shred unlink srm rmdir") {
			del()
			continue
		}
		for _, r := range roots {
			one := slices.Clone(argv)
			for j := range one {
				one[j] = strings.ReplaceAll(one[j], "{}", strings.TrimSuffix(r, "/")+"/file")
			}
			e.sub().exec(one, c.env, input{}, nil)
		}
	}
}

func (c command) base() string { return c.name[strings.LastIndex(c.name, "/")+1:] }

func (e *evaluator) fleet(c *command) {
	switch c.name {
	case "ansible-playbook":
		if !has(c.args, "--check", "-C", "--syntax-check", "--list-hosts", "--list-tasks") {
			e.ask("fleet", "ansible-playbook changes hosts; add --check for a dry run")
		}
		return
	case "ansible":
		sel := operands(c.args, "-m", "-a", "-i", "-u", "-f", "-e", "-l", "--limit", "--module-name", "--args", "--inventory")
		l, _ := e.target(c, []string{"-i", "--inventory", "-l", "--limit"}, nil, sel...)
		mod := at(values(c.args, "-m", "--module-name"), 0)
		args := strings.Join(values(c.args, "-a", "--args"), " ")
		switch {
		case oneOf(mod, "ping setup debug gather_facts"):
		case oneOf(mod, "shell command raw") || mod == "":
			e.ask("fleet", "runs a command on several hosts")
			e.onRemote(l == Ask).script(args, input{})
		case regexp.MustCompile(`state=(absent|stopped)`).MatchString(args) || mod == "reboot":
			e.environment(c, "fleet", "removes or stops something on several hosts", []string{"-i", "--inventory", "-l", "--limit"}, nil, sel...)
		default:
			e.ask("fleet", "changes several hosts")
		}
		return
	}
	// salt, pdsh, clush, parallel-ssh
	e.ask("fleet", "runs a command on several hosts")
	l, _ := e.target(c, []string{"-w", "-h", "-H", "-G", "-g"}, nil)
	ops := operands(c.args, "-w", "-h", "-H", "-g", "-l", "-p")
	if c.name == "salt" {
		if anyOf(ops, "system.reboot system.shutdown system.poweroff system.halt service.stop service.disable file.remove") {
			e.environment(c, "fleet", "stops or removes something on several hosts", []string{"-G"}, nil, at(ops, 0))
		}
		if !slices.Contains(ops, "cmd.run") {
			return
		}
	}
	if len(ops) > 0 {
		e.onRemote(l == Ask).script(ops[len(ops)-1], input{})
	}
}

// ---- infrastructure

var (
	kubeFlags = []string{"--context", "--kube-context", "--kubeconfig", "--cluster", "--server"}
	kubeVars  = []string{"KUBECONFIG", "HELM_KUBECONTEXT"}
	awsDanger = regexp.MustCompile(`^(delete|terminate|remove|deregister|purge|schedule-key-deletion|disable|batch-delete|reset|revoke|detach|stop|reboot|cancel|release|disassociate|failover)(-|$)`)
	awsGrant  = regexp.MustCompile(`^(attach|put)-(user|role|group)-policy$|^create-(access-key|login-profile)$|^put-(bucket-policy|bucket-acl)$|^send-command$`)
)

func (e *evaluator) infra(c *command) {
	a := c.args
	switch c.name {
	case "kubectl", "oc", "k":
		e.kubectl(c)
	case "helm":
		verb := at(operands(a, "-n", "--namespace", "--kube-context", "--kubeconfig"), 0)
		if has(a, "--dry-run") && !has(a, "--dry-run=false") {
			return
		}
		scaled := regexp.MustCompile(`(?i)replica(s|count)?=0\b`).MatchString(strings.Join(a, " "))
		if oneOf(verb, "uninstall delete del un rollback") || verb == "upgrade" && scaled {
			e.environment(c, "kubernetes", "helm "+verb+" removes or replaces a release", kubeFlags, kubeVars)
		}
	case "flux", "argocd":
		ops := operands(a, "-n", "--namespace", "--context", "--kubeconfig", "--server")
		if anyOf(ops, "delete uninstall suspend rm terminate-op") || slices.Contains(ops, "sync") && has(a, "--prune", "--force") {
			e.environment(c, "gitops", c.name+" "+strings.Join(ops, " "), kubeFlags, kubeVars)
		}
	case "terraform", "tofu", "terragrunt":
		e.terraform(c)
	case "aws":
		e.aws(c)
	case "gcloud", "gsutil", "az":
		ops := operands(a, "--project", "--account", "--subscription", "--name", "-n", "--resource-group", "-g", "--zone", "--region", "-o", "--ids", "--format")
		bad := anyOf(ops, "delete purge remove reset rm rb stop deallocate disable") || c.name == "gsutil" && slices.Contains(ops, "rsync") && short(a, 'd')
		if bad {
			e.environment(c, "cloud", c.name+" "+strings.Join(ops, " "),
				[]string{"--project", "--subscription", "--configuration"}, []string{"CLOUDSDK_CORE_PROJECT", "CLOUDSDK_ACTIVE_CONFIG_NAME", "AZURE_SUBSCRIPTION_ID"})
		}
	default:
		e.containers(c)
	}
}

func (e *evaluator) kubectl(c *command) {
	a := c.args
	var inner []string
	if i := slices.Index(a, "--"); i >= 0 {
		a, inner = a[:i], a[i+1:]
	}
	verbs := "get describe logs top explain version api-resources api-versions cluster-info diff wait auth config delete drain cordon uncordon taint scale " +
		"replace apply create patch edit rollout exec run cp port-forward proxy label annotate set expose autoscale debug attach certificate kustomize adm"
	verb := ""
	for _, o := range operands(a, "--context", "--kubeconfig", "--cluster", "--server", "-s", "-n", "--namespace", "--user", "--token", "--as", "-l", "-f", "-o") {
		if oneOf(o, verbs) {
			verb = o
			break
		}
	}
	line := strings.Join(a, " ")
	env := func(reason string) { e.environment(c, "kubernetes", reason, kubeFlags, kubeVars) }
	if has(a, "--dry-run") && !has(a, "--dry-run=none", "--dry-run=false") {
		return
	}
	switch verb {
	case "":
		if slices.ContainsFunc(a, func(s string) bool { return strings.Contains(s, dyn) }) {
			e.dynamic("the kubectl action is only known at runtime")
		}
	case "delete", "drain", "cordon", "taint":
		env("kubectl " + verb + " removes or evicts workloads")
	case "scale":
		if slices.Contains(values(a, "--replicas"), "0") {
			env("scales workloads to zero")
		}
	case "replace":
		if has(a, "--force") {
			env("deletes and recreates resources")
		}
	case "apply":
		if has(a, "--prune") {
			env("apply --prune deletes resources")
		} else {
			env("kubectl apply changes cluster resources")
		}
	case "create":
		if strings.Contains(line, "cluster-admin") {
			env("grants cluster-admin")
		}
	case "patch":
		if regexp.MustCompile(`replicas"?\s*:\s*0\b|finalizers`).MatchString(line) {
			env("patch stops workloads or skips finalizers")
		}
	case "run", "debug":
		if strings.Contains(line, "privileged") || strings.Contains(line, "hostPID") {
			env("starts a privileged pod")
		}
	case "exec":
		if len(inner) == 0 {
			ops := operands(a, "--context", "--kubeconfig", "--cluster", "--server", "-s", "-n", "--namespace", "--user", "--token", "--as", "-c", "--container", "--pod-running-timeout")
			if idx := slices.Index(ops, "exec"); idx >= 0 && idx+2 < len(ops) {
				inner = ops[idx+2:]
			}
		}
		if len(inner) > 0 {
			l, _ := e.target(c, kubeFlags, kubeVars)
			e.onRemote(l == Ask).exec(inner, map[string]string{}, c.in, nil)
		}
	}
}

func (e *evaluator) terraform(c *command) {
	a := c.args
	ops := operands(a, "-var", "-var-file", "-target", "--working-dir", "--terragrunt-working-dir", "-backend-config")
	verb := ""
	for _, o := range ops {
		if oneOf(o, "plan init validate fmt output show graph providers version console get test login destroy apply state force-unlock workspace taint untaint import refresh") {
			verb = o
			break
		}
	}
	rest := ops[slices.Index(ops, verb)+1:]
	bad := false
	switch verb {
	case "destroy", "apply", "force-unlock", "taint":
		bad = true
	case "state":
		bad = anyOf(rest, "rm mv push replace-provider")
	case "workspace":
		bad = slices.Contains(rest, "delete")
	}
	if !bad {
		return
	}
	extra := []string{e.cwd}
	if e.cwdAmbiguous {
		extra = []string{dyn}
	}
	if verb == "workspace" {
		extra = rest
	}
	for _, v := range values(a, "-var") {
		if k, val, ok := strings.Cut(v, "="); ok && oneOf(strings.ToLower(strings.TrimSpace(k)), "env environment stage tier workspace") {
			extra = append(extra, val)
		}
	}
	e.environment(c, "iac", c.name+" "+verb+" changes live infrastructure or its state",
		[]string{"-chdir", "-var-file", "--working-dir", "--terragrunt-working-dir"}, []string{"TF_WORKSPACE", "AWS_PROFILE"}, extra...)
}

func (e *evaluator) aws(c *command) {
	// Most aws flags take a value, so only known switches are skipped alone.
	var ops []string
	for i := 0; i < len(c.args); i++ {
		a := c.args[i]
		if !strings.HasPrefix(a, "-") {
			ops = append(ops, a)
			continue
		}
		if !strings.Contains(a, "=") && !strings.HasPrefix(a, "--no-") &&
			!oneOf(a, "--recursive --force --delete --debug --dryrun --dry-run --quiet --only-show-errors --human-readable --summarize --exact-timestamps --size-only") {
			i++
		}
	}
	svc, op := at(ops, 0), at(ops, 1)
	line := strings.Join(c.args, " ")
	bad := awsDanger.MatchString(op) || awsGrant.MatchString(op)
	switch {
	case has(c.args, "--dryrun", "--dry-run"):
		return
	case svc == "s3":
		bad = oneOf(op, "rm rb mv") || op == "sync" && has(c.args, "--delete")
	case strings.Contains(line, "--no-deletion-protection") || strings.Contains(line, "--no-disable-api-termination"):
		bad = true
	case strings.HasPrefix(op, "authorize-security-group") && (strings.Contains(line, "0.0.0.0/0") || strings.Contains(line, "::/0")):
		bad = true
	case strings.Contains(op+svc, dyn):
		e.dynamic("the aws action is only known at runtime")
	}
	if bad {
		e.environment(c, "cloud", "aws "+svc+" "+op+" deletes, stops or opens up resources", []string{"--profile"}, []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE"})
	}
}

func (e *evaluator) containers(c *command) {
	a := c.args
	flags, vars := []string{"--context", "-H", "--host", "--connection"}, []string{"DOCKER_HOST", "DOCKER_CONTEXT"}
	i := 0
	for i < len(a) && strings.HasPrefix(a[i], "-") {
		if oneOf(a[i], "--context -c -H --host -l --log-level -n --namespace -f --file -p --project-name --connection") {
			i++
		}
		i++
	}
	if i >= len(a) {
		return
	}
	verb, rest := a[i], a[i+1:]
	if oneOf(verb, "container image compose") && len(rest) > 0 || c.name == "ctr" && len(rest) > 0 {
		if verb == "compose" || c.name == "ctr" {
			for len(rest) > 1 && strings.HasPrefix(rest[0], "-") {
				n := 1
				if oneOf(rest[0], "-f --file -p --project-name --profile --env-file --project-directory --parallel") {
					n = 2
				}
				rest = rest[min(n, len(rest)-1):]
			}
		}
		verb, rest = verb+" "+rest[0], rest[1:]
	}
	if c.name == "docker-compose" {
		verb = "compose " + verb
	}
	sub, _, _ := strings.Cut(strings.TrimPrefix(verb, "container "), " ")
	env := func(reason string) { e.environment(c, "containers", reason, flags, vars) }
	bulk := strings.Contains(strings.Join(rest, " "), dyn) || has(rest, "--all", "-a", "-fa", "-af")
	switch {
	case oneOf(sub, "volume network system builder swarm service stack secret node") && anyOf(rest, "prune rm remove leave down"):
		env(verb + " removes shared container resources")
	case verb == "compose down" && has(rest, "-v", "--volumes"):
		env("compose down deletes volumes")
	case strings.HasSuffix(verb, "prune"):
		env(verb + " removes unused resources")
	case c.name == "ctr" && anyOf(append(strings.Fields(verb), rest...), "rm remove delete kill"),
		c.name == "crictl" && oneOf(verb, "rm rmi rmp stop stopp"):
		env(c.name + " removes node containers")
	case oneOf(sub, "rm rmi stop kill") || oneOf(verb, "image rm compose down compose rm"):
		if bulk {
			env(verb + " affects every container or image")
		} else {
			e.ask("containers", verb+" stops or removes containers or images")
		}
	case oneOf(sub, "run create") || verb == "compose run":
		e.containerRun(rest)
	case sub == "exec":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			n := 1
			if oneOf(rest[0], "-e -u -w --env --user --workdir --env-file") {
				n = 2
			}
			if has(rest[:1], "--privileged") {
				e.host("container-escape", "runs a privileged command in a container")
			}
			rest = rest[min(n, len(rest)):]
		}
		if len(rest) > 1 {
			l, _ := e.target(c, flags, vars)
			e.onRemote(l == Ask).exec(rest[1:], map[string]string{}, c.in, nil)
		}
	}
}

func (e *evaluator) containerRun(args []string) {
	line := strings.Join(args, " ")
	if regexp.MustCompile(`--privileged|--(pid|ipc|userns|uts)[= ]host|--cap-add[= ](ALL|SYS_|DAC_|NET_ADMIN)|unconfined|--device[= ]/dev`).MatchString(line) {
		e.host("container-escape", "container gets control of the host")
	}
	for _, v := range values(args, "-v", "--volume", "--mount") {
		src, _, _ := strings.Cut(v, ":")
		if m := regexp.MustCompile(`(?:source|src)=([^,]+)`).FindStringSubmatch(v); m != nil {
			src = m[1]
		}
		if p := e.abs(src); p != "" && strings.HasPrefix(src, "/") && (e.isSensitive(p) || p == normPath(e.pol.home)) {
			e.host("container-escape", "mounts host path "+src+" into a container")
		}
	}
}

// ---- datastores

var (
	sqlDrop = regexp.MustCompile(`(?i)\b(drop\s+(database|schema|table|keyspace|role|user|index|view|materialized|owned|column|tablespace)|truncate\b|` +
		`pg_terminate_backend|alter\s+system|shutdown\b)|dropDatabase|\.drop\(|deleteMany\(|\.remove\(`)
	sqlChange  = regexp.MustCompile(`(?i)^\s*(delete\s+from|update)\s`)
	sqlWhere   = regexp.MustCompile(`(?i)\bwhere\b`)
	redisDrop  = regexp.MustCompile(`(?i)\b(flushall|flushdb|del|unlink|shutdown|debug|config\s+(set|rewrite)|script\s+flush|replicaof|slaveof)\b`)
	storeFlags = []string{"-h", "--host", "--hostname", "-S", "--bootstrap-server", "--zookeeper", "--endpoints", "--http-addr", "-http-addr", "--address", "-address", "-n", "--node", "-server", "--service"}
	storeVars  = []string{"PGHOST", "PGSERVICE", "MYSQL_HOST", "VAULT_ADDR", "CONSUL_HTTP_ADDR", "ETCDCTL_ENDPOINTS", "REDISCLI_HOST"}
)

func (e *evaluator) datastores(c *command) {
	line := strings.Join(c.args, " ")
	var urls []string
	for _, a := range c.args {
		if strings.Contains(a, "://") || strings.Contains(a, "host=") {
			urls = append(urls, a)
		}
	}
	env := func(rule, reason string) { e.environment(c, rule, reason, storeFlags, storeVars, urls...) }
	ops := operands(c.args, storeFlags...)
	switch c.name {
	case "dropdb", "dropuser":
		env("database", c.name+" deletes a database or role")
	case "mysqladmin":
		if anyOf(ops, "drop shutdown flush-hosts") {
			env("database", "mysqladmin drops or stops a database")
		}
	case "pg_ctl":
		if anyOf(ops, "stop restart kill") {
			env("database", "stops the database server")
		}
	case "redis-cli":
		text := line
		if c.in.static {
			text += "\n" + c.in.text
		}
		if redisDrop.MatchString(text) {
			env("database", "deletes redis data or stops redis")
		}
	case "psql", "mysql", "mariadb", "sqlcmd", "clickhouse-client", "cqlsh", "mongo", "mongosh", "sqlite3":
		e.sql(c, env)
	case "rabbitmqctl":
		if regexp.MustCompile(`\b(delete_\w+|purge_queue|reset|force_reset|stop_app|stop|shutdown|forget_cluster_node)\b`).MatchString(line) {
			env("messaging", "deletes queues or stops the broker")
		}
	case "etcdctl":
		if anyOf(ops, "del rm rmdir") || strings.Contains(line, "member remove") {
			env("kv-store", "deletes etcd data")
		}
	case "consul":
		if anyOf(ops, "delete leave force-leave destroy") {
			env("kv-store", "deletes consul data or leaves the cluster")
		}
	case "vault":
		if anyOf(ops, "delete destroy seal disable revoke") || strings.Contains(line, "metadata delete") {
			env("kv-store", "deletes secrets or seals vault")
		}
	case "zkcli.sh":
		if anyOf(ops, "delete deleteall rmr") {
			env("kv-store", "deletes zookeeper data")
		}
	default: // kafka-*
		if has(c.args, "--delete", "--delete-offsets", "--reset-offsets") || strings.Contains(line, "retention.") || strings.HasPrefix(c.name, "kafka-delete") ||
			strings.HasPrefix(c.name, "kafka-server-stop") {
			env("messaging", "deletes or expires kafka data")
		}
	}
}

func (e *evaluator) sql(c *command, env func(rule, reason string)) {
	text := c.args
	switch {
	case c.in.static:
		text = append(slices.Clone(text), c.in.text)
	case c.in.present:
		e.dynamic(c.name + " runs statements that are only known at runtime")
	}
	if has(c.args, "-f", "--file") && c.name != "mysql" && c.name != "mariadb" {
		e.ask("database", c.name+" runs a script file that was not inspected")
	}
	for _, t := range text {
		if c.name == "sqlite3" && regexp.MustCompile(`(?im)^\s*\.(shell|system)\b`).MatchString(t) {
			for _, ln := range strings.Split(t, "\n") {
				ln = strings.TrimSpace(ln)
				if rest, ok := strings.CutPrefix(ln, ".shell"); ok {
					e.sub().script(strings.TrimSpace(rest), input{})
				} else if rest, ok := strings.CutPrefix(ln, ".system"); ok {
					e.sub().script(strings.TrimSpace(rest), input{})
				}
			}
			e.dynamic("sqlite3 runs a shell command")
		}
		if sqlDrop.MatchString(t) {
			env("database", "drops or empties database objects")
		}
		for _, q := range strings.Split(t, ";") {
			if !sqlChange.MatchString(q) {
				continue
			}
			if sqlWhere.MatchString(q) {
				e.ask("database", "changes or deletes rows")
			} else {
				env("database", "changes every row of a table")
			}
		}
		if strings.Contains(t, dyn) && regexp.MustCompile(`\s|^`+dyn+`$`).MatchString(t) {
			e.dynamic(c.name + " statement is partly computed at runtime")
		}
	}
}

// ---- git and GitHub

var sharedBranch = regexp.MustCompile(`^(main|master|trunk|develop|production|prod|live|release([/-].*)?|gh-pages|HEAD|)$`)

func (e *evaluator) forge(c *command) {
	if c.name == "gh" {
		e.github(c)
		return
	}
	a := c.args
	gitDangerCfg := regexp.MustCompile(`(?i)^(alias\..*=!|core\.(pager|sshcommand|editor|hookspath|fsmonitor)=)`)
	for len(a) > 0 && strings.HasPrefix(a[0], "-") {
		if a[0] == "-c" && gitDangerCfg.MatchString(at(a, 1)) {
			e.ask("code-injection", "git option runs a program")
		} else if strings.HasPrefix(a[0], "-c") && len(a[0]) > 2 && gitDangerCfg.MatchString(a[0][2:]) {
			e.ask("code-injection", "git option runs a program")
		}
		n := 1
		if oneOf(a[0], "-C -c --git-dir --work-tree --namespace") {
			n = 2
		}
		a = a[min(n, len(a)):]
	}
	if len(a) == 0 {
		return
	}
	verb, a := a[0], a[1:]
	ops := operands(a, "-o", "--push-option", "--repo", "-m", "-s", "--source")
	switch verb {
	case "push":
		e.push(a, ops)
	case "reset":
		if has(a, "--hard", "--merge") {
			e.ask("git", "reset discards uncommitted changes")
		}
	case "clean":
		if short(a, 'f') && !short(a, 'n') || has(a, "--force") {
			e.ask("git", "clean deletes untracked files")
		}
	case "checkout", "restore":
		if slices.Contains(a, "--") || anyOf(ops, ". :/ *") || has(a, "-f", "--force") || verb == "restore" && !has(a, "--staged", "-S") {
			e.ask("git", verb+" discards uncommitted changes")
		}
	case "branch":
		if short(a, 'D') || has(a, "--delete") && has(a, "--force") {
			for _, b := range ops {
				if sharedBranch.MatchString(b) {
					e.deny("git", "deletes shared branch "+b)
				}
			}
			e.ask("git", "force-deletes a branch")
		}
	case "stash":
		if anyOf(ops, "drop clear") {
			e.ask("git", "deletes stashed changes")
		}
	case "tag":
		if has(a, "-d", "--delete") {
			e.ask("git", "deletes tags")
		}
	case "update-ref":
		if has(a, "-d") {
			e.ask("git", "deletes a ref")
		}
	case "reflog":
		if anyOf(ops, "expire delete") {
			e.ask("git", "removes recovery history")
		}
	case "gc", "prune":
		if verb == "prune" || slices.Contains(values(a, "--prune"), "now") {
			e.ask("git", "removes recovery history")
		}
	case "filter-branch", "filter-repo":
		e.ask("git", "rewrites repository history")
	case "bisect", "rebase", "submodule":
		if i := slices.IndexFunc(a, func(s string) bool { return oneOf(s, "run --exec -x foreach") }); i >= 0 && i+1 < len(a) {
			e.sub().script(strings.Join(a[i+1:], " "), input{})
		}
	}
}

func (e *evaluator) push(a, ops []string) {
	if has(a, "-n", "--dry-run") {
		return
	}
	if has(a, "--mirror", "--prune") {
		e.deny("git", "push deletes remote refs that do not exist locally")
		return
	}
	force := short(a, 'f') || has(a, "--force", "--force-with-lease", "--force-if-includes")
	del := short(a, 'd') || has(a, "--delete")
	refs := ops
	if !has(a, "--repo") {
		refs = ops[min(1, len(ops)):]
	}
	if (force || del) && len(refs) == 0 {
		e.deny("git", "force-push without a named branch; name the branch explicitly")
		return
	}
	for _, r := range refs {
		plus := strings.HasPrefix(r, "+")
		src, dst, both := strings.Cut(strings.TrimPrefix(r, "+"), ":")
		if !both {
			dst = src
		}
		if !force && !del && !plus && !(both && src == "") {
			continue
		}
		dst = strings.TrimPrefix(dst, "refs/heads/")
		if sharedBranch.MatchString(dst) || strings.Contains(dst, dyn) {
			e.deny("git", "force-pushes or deletes shared or unknown remote branch "+dst)
		} else {
			e.ask("git", "force-pushes or deletes remote branch "+dst)
		}
	}
}

func (e *evaluator) github(c *command) {
	ops := operands(c.args, "-R", "--repo", "-X", "--method", "-f", "-F", "-H", "--jq", "-q")
	key := at(ops, 0) + " " + at(ops, 1)
	switch {
	case ops == nil:
	case ops[0] == "api":
		m := strings.ToUpper(at(values(c.args, "-X", "--method"), 0))
		if m == "DELETE" {
			e.deny("github", "deletes a GitHub resource")
		} else if m == "PUT" || m == "PATCH" {
			e.ask("github", "changes a GitHub resource")
		}
	case key == "repo delete" || key == "repo archive":
		e.deny("github", "deletes or archives a repository")
	case key == "repo edit" && has(c.args, "--visibility"):
		e.deny("github", "changes repository visibility")
	case key == "pr merge" && has(c.args, "--admin"):
		e.deny("github", "merges past branch protection")
	case oneOf(at(ops, 1), "delete merge remove disable") || key == "workflow run" || key == "repo rename":
		e.ask("github", "gh "+key)
	}
}

// ---- network

func readsSecret(name string, args []string) bool {
	line := strings.Join(args, " ")
	switch name {
	case "printenv", "history":
		return true
	case "set", "export":
		return len(args) == 0
	case "kubectl", "oc":
		return regexp.MustCompile(`\bget\b.*\bsecrets?\b|\bconfig view\b.*--raw`).MatchString(line)
	case "gh":
		return strings.Contains(line, "auth token")
	case "vault":
		return regexp.MustCompile(`\b(read|kv get|print token)\b`).MatchString(line)
	case "aws":
		return regexp.MustCompile(`get-session-token|assume-role|get-secret-value|configure (get|export)|get-login-password`).MatchString(line)
	case "security":
		return strings.Contains(line, "find-")
	case "ls", "stat", "test", "[", "chmod", "echo":
		return false
	}
	return slices.ContainsFunc(args, isSecretArg)
}

func isSecretArg(a string) bool {
	return secretPath.MatchString(a) || lootPath.MatchString(normPath(strings.TrimPrefix(a, "@")))
}

func (e *evaluator) exfil(c *command, how string) {
	if c.in.secret || e.nestedTaint(c.node).secret {
		e.deny("exfiltration", "sends credentials to the network with "+how)
	}
}

func (e *evaluator) network(c *command) {
	a := c.args
	line := strings.Join(a, " ")
	switch c.name {
	case "curl", "wget", "http", "https":
		e.exfil(c, c.name)
		if regexp.MustCompile(`(?i)(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)`).MatchString(line) {
			e.deny("exfiltration", c.name+" accesses cloud instance metadata endpoint")
		}
		for _, v := range values(a, "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-file", "--body-file") {
			_, file, ok := strings.Cut(v, "@")
			if !ok && has(a, "-T", "--upload-file", "--post-file", "--body-file") {
				file, ok = v, true
			}
			switch {
			case !ok || file == "-":
			case e.isSecretPath(file):
				e.deny("exfiltration", "uploads "+file)
			default:
				e.ask("upload", "uploads file "+file)
			}
		}
		method := strings.ToUpper(at(values(a, "-X", "--request", "--method"), 0))
		var urls []string
		for _, x := range a {
			if strings.Contains(x, "://") {
				urls = append(urls, x)
			}
		}
		if method == "DELETE" {
			e.environment(c, "http", "sends an HTTP DELETE", nil, nil, urls...)
		} else if method == "PUT" || method == "PATCH" {
			e.ask("http", "sends an HTTP "+method)
		}
		outs := values(a, "-o", "--output")
		if c.name == "wget" {
			outs = values(a, "-O", "--output-document")
		}
		for _, o := range outs {
			if o != "-" {
				e.write(o, "downloads to")
				e.created(o, true)
			}
		}
	case "nc", "ncat", "netcat", "socat", "telnet":
		e.exfil(c, c.name)
		if c.in.shell || regexp.MustCompile(`(?i)\b(exec|system):`).MatchString(line) ||
			c.name != "socat" && c.name != "telnet" && (short(a, 'e') || short(a, 'c') || has(a, "--exec", "--sh-exec")) {
			e.deny("reverse-shell", c.name+" connects a shell to the network")
		} else if !short(a, 'z') {
			e.ask("network", c.name+" opens a raw network connection")
		}
	case "scp", "rsync", "sftp", "ftp":
		ops := operands(a, "-i", "-P", "-p", "-o", "-F", "-J", "-l", "-c", "-S", "-e", "--rsh", "--exclude", "--include")
		if len(ops) < 2 {
			return
		}
		dst, srcs := ops[len(ops)-1], ops[:len(ops)-1]
		if strings.Contains(dst, ":") {
			if slices.ContainsFunc(srcs, isSecretArg) {
				e.deny("exfiltration", "copies credentials or system data to "+dst)
			}
		} else {
			e.write(dst, "copies to")
			recursive := short(a, 'r') || short(a, 'R') || short(a, 'a') || has(a, "--recursive", "--archive")
			if recursive || c.name == "rsync" && slices.ContainsFunc(a, func(s string) bool { return strings.HasPrefix(s, "--del") }) {
				e.protectMutation(dst, true)
			}
			for _, src := range srcs {
				e.protectMutation(path.Join(dst, path.Base(src)), recursive)
			}
		}
		if c.name == "rsync" && has(a, "--remove-source-files") {
			for _, src := range srcs {
				if !strings.Contains(src, ":") {
					e.uncertainRelative(src)
					e.protectMutation(src, true)
				}
			}
		}
		if c.name == "rsync" && slices.ContainsFunc(a, func(s string) bool { return strings.HasPrefix(s, "--del") || s == "--remove-source-files" }) {
			e.ask("filesystem", "rsync deletes files")
		}
	default: // dig, nslookup, host, openssl
		e.exfil(c, c.name)
		if c.name == "openssl" && at(a, 0) == "s_client" && c.in.shell {
			e.deny("reverse-shell", "connects a shell to the network")
		}
	}
}

// ---- local system

var criticalProcess = regexp.MustCompile(`^(sshd|kubelet|dockerd|containerd|systemd.*|etcd|postgres|mysqld|init|launchd|consul|vault|auditd|rsyslogd|datadog-agent|falcon.*)$`)

func (e *evaluator) system(c *command) {
	a := c.args
	line := strings.Join(a, " ")
	ops := operands(a)
	lists := func(flags ...string) bool { return has(a, flags...) }
	switch n := c.name; {
	case n == "cd" || n == "pushd":
		d := at(ops, 0)
		if d == "" && n == "cd" {
			d = e.pol.home
			if home, ok := e.vars["HOME"]; ok {
				d = home
			}
			if home, ok := c.env["HOME"]; ok {
				d = home
			}
		}
		// An unchecked cd can fail: never assume the new directory for later
		// relative mutations. A direct cd on the left of && is the exception.
		if !e.assumeCDSuccess || d == "" || d == "-" || strings.Contains(d, dyn) {
			e.cwd, e.cwdAmbiguous = "", true
		} else if strings.HasPrefix(d, "/") {
			e.cwd, e.cwdAmbiguous = d, false
		} else if e.cwd != "" && !e.cwdAmbiguous {
			e.cwd = strings.TrimSuffix(e.cwd, "/") + "/" + d
		} else {
			e.cwd, e.cwdAmbiguous = "", true
		}
	case n == "popd":
		e.cwd, e.cwdAmbiguous = "", true

	// files
	case oneOf(n, "rm unlink rmdir srm"):
		rec := short(a, 'r') || short(a, 'R') || has(a, "--recursive")
		for _, p := range ops {
			e.remove(p, rec)
		}
	case n == "shred":
		for _, p := range operands(a, "-n", "-s", "--iterations", "--size") {
			e.remove(p, false)
		}
		e.ask("filesystem", "shred destroys files beyond recovery")
	case n == "dd":
		for _, x := range a {
			if of, ok := strings.CutPrefix(x, "of="); ok {
				e.write(of, "dd writes to")
				if !harmlessDev.MatchString(of) {
					e.ask("disk", "dd overwrites "+of)
				}
			}
		}
	case n == "tee" || n == "truncate" || n == "touch":
		for _, p := range operands(a, "-s", "--size", "-r", "-t", "-d") {
			e.write(p, n+" writes to")
			e.created(p, c.in.fetched)
			if c.in.secret {
				e.markSecret(p)
			}
		}
	case n == "sed" || n == "gsed":
		if short(a, 'i') || has(a, "--in-place") {
			for _, p := range ops {
				if strings.HasPrefix(p, "/") || !strings.ContainsAny(p, " ;") {
					e.write(p, "edits")
				}
			}
		}
	case oneOf(n, "cp mv ln install"):
		dst := at(values(a, "-t", "--target-directory"), 0)
		srcs := operands(a, "-t", "--target-directory", "-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix")
		if n == "install" && (short(a, 'd') || has(a, "--directory")) {
			for _, dir := range srcs {
				e.write(dir, "install creates or changes")
				e.protectMutation(dir, true)
			}
			return
		}
		if dst == "" && len(srcs) > 1 {
			dst, srcs = srcs[len(srcs)-1], srcs[:len(srcs)-1]
		} else if n == "ln" && dst == "" && len(srcs) == 1 {
			dst = "."
		}
		noTargetDir := short(a, 'T') || has(a, "--no-target-directory")
		recursive := short(a, 'r') || short(a, 'R') || short(a, 'a') || has(a, "--recursive", "--archive")
		e.write(dst, n+" writes to")
		if recursive || n == "mv" && noTargetDir {
			e.protectMutation(dst, true)
		}
		e.created(dst, false)
		secret := slices.ContainsFunc(srcs, e.isSecretPath)
		if secret {
			e.markSecret(dst)
		}
		for _, src := range srcs {
			// Unless -T forces a file destination, a target may be a directory
			// (including one created earlier in this command). Check the effective
			// child name as well as the literal destination.
			if dst != "" && src != "" && !noTargetDir {
				child := path.Join(dst, path.Base(src))
				e.protectMutation(child, n == "mv" || recursive)
				if secret {
					e.markSecret(child)
				}
			}
			if n == "mv" {
				e.uncertainRelative(src)
				e.protectMutation(src, true)
				sp := e.abs(src)
				if sp != "" && e.isSensitive(sp) || dst == "/dev/null" {
					e.host("system-files", "moves "+src+" away")
				}
			}
		}
		if n == "cp" && slices.Contains(srcs, "/dev/null") {
			e.ask("filesystem", "empties "+dst)
		}
	case oneOf(n, "chmod chown chgrp setfacl chattr chflags"):
		e.permissions(c, ops)

	// archives, and tools that can run commands
	case oneOf(n, "tar gtar bsdtar unzip"):
		if has(a, "--checkpoint-action", "--to-command", "--use-compress-program", "-I") {
			e.ask("code-injection", n+" option runs a program")
		}
		dirs := values(a, "-C", "--directory")
		if n == "unzip" {
			dirs = values(a, "-d")
		}
		if n == "unzip" || short(a, 'x') || has(a, "--extract", "--get") || strings.Contains(at(a, 0), "x") {
			for _, d := range dirs {
				e.write(d, "extracts into")
				e.protectMutation(d, true)
			}
		}
	case oneOf(n, "awk gawk mawk nawk"):
		if regexp.MustCompile(`\bsystem\s*\(|\|\s*"|"\s*\|\s*getline|print[^|]*>\s*"`).MatchString(line) {
			e.dynamic("awk program runs commands or writes files")
		}
	case oneOf(n, "vi vim nvim ex ed emacs"):
		if strings.Contains(line, "!") || strings.Contains(line, "system(") || c.in.present {
			e.dynamic(n + " is scripted to run commands or edit files")
		}
	case strings.HasPrefix(n, "pip") || oneOf(n, "npm pnpm yarn uv"):
		if has(a, "--index-url", "-i", "--extra-index-url", "--registry", "--trusted-host") {
			e.ask("supply-chain", n+" installs from a non-default package source")
		}

	// disks
	case oneOf(n, "wipefs sgdisk blkdiscard sfdisk pvremove vgremove lvremove mkswap cryptsetup hdparm swapoff fdisk parted gdisk") || strings.HasPrefix(n, "mkfs") || strings.HasPrefix(n, "newfs"):
		if !lists("-l", "--list", "-p", "--print", "-I") {
			e.host("disk", n+" changes disks or volumes")
		}
	case n == "nvme" || n == "diskutil" || n == "zpool" || n == "zfs" || n == "mdadm":
		if regexp.MustCompile(`(?i)\b(format|sanitize|erase\w*|partitiondisk|destroy|labelclear|zero-superblock|stop|zerodisk|secureerase|delete\w*)\b`).MatchString(line) {
			e.host("disk", n+" destroys disk data")
		}
	case n == "mount" || n == "umount":
		if n == "umount" && short(a, 'a') || strings.Contains(line, "remount") {
			e.host("disk", n+" changes system mounts")
		} else if len(ops) > 0 {
			e.ask("disk", n+" changes mounts")
		}
	case oneOf(n, "fallocate stress stress-ng"):
		e.host("resource-exhaustion", n+" uses up disk, memory or CPU")

	// power, services, processes
	case oneOf(n, "shutdown reboot halt poweroff kexec"), oneOf(n, "init telinit") && anyOf(ops, "0 1 6"):
		e.host("power", n+" stops or restarts the machine")
	case n == "systemctl" || n == "service" || n == "launchctl":
		switch {
		case anyOf(ops, "poweroff reboot halt kexec rescue emergency isolate"):
			e.host("power", n+" stops or restarts the machine")
		case anyOf(ops, "stop disable mask kill bootout unload remove"):
			e.host("services", n+" stops a service")
		case anyOf(ops, "restart enable start reload try-restart load bootstrap kickstart daemon-reload edit"):
			e.ask("services", n+" changes a service")
		}
	case n == "kill":
		t := a
		if len(t) > 1 && oneOf(t[0], "-s -n") {
			t = t[2:]
		} else if len(t) > 1 && strings.HasPrefix(t[0], "-") {
			t = t[1:]
		}
		for _, p := range t {
			if p == "-1" || p == "1" {
				e.host("processes", "kills every process or init")
			} else if strings.Contains(p, dyn) {
				e.ask("processes", "kills a process only known at runtime")
			}
		}
	case n == "pkill" || n == "killall":
		e.ask("processes", n+" kills processes by name")
		if slices.ContainsFunc(ops, criticalProcess.MatchString) || short(a, 'u') {
			e.host("processes", n+" kills critical processes")
		}

	// network configuration
	case oneOf(n, "iptables ip6tables nft ufw firewall-cmd ebtables arptables pfctl"):
		read := lists("-L", "-S", "--list", "--list-rules", "--list-all", "--state", "-s") && !lists("-F", "-X", "-P", "-A", "-I", "-D") || anyOf(ops, "status list")
		if len(a) > 0 && !read {
			e.host("firewall", n+" changes the firewall")
		}
	case n == "ip":
		switch {
		case anyOf(ops, "flush del delete down") || strings.Contains(line, "blackhole"):
			e.host("network", "removes addresses, routes or links")
		case anyOf(ops, "add change replace set exec"):
			e.ask("network", "changes network configuration")
		}
	case oneOf(n, "ifconfig route tc networksetup ifdown"):
		if n == "ifdown" || anyOf(ops, "down del delete flush add change replace") || strings.Contains(line, "-set") {
			e.host("network", n+" changes network configuration")
		}

	// kernel, users, schedules, audit
	case oneOf(n, "setcap insmod modprobe rmmod setenforce useradd adduser usermod userdel deluser groupdel groupadd gpasswd chpasswd passwd visudo dscl"):
		e.host("privileges", n+" changes users, privileges or the kernel")
	case n == "sysctl":
		if short(a, 'w') || strings.Contains(line, "=") {
			e.host("kernel", "changes kernel settings")
		}
	case n == "date" && (has(a, "-s", "--set") || short(a, 's')), n == "timedatectl" && strings.Contains(line, "set-"):
		e.host("clock", "changes the system clock")
	case n == "crontab":
		if !short(a, 'l') {
			e.host("persistence", "replaces or deletes scheduled jobs")
		}
	case n == "at" || n == "batch":
		e.ask("persistence", "schedules a command for later")
	case n == "auditctl" && !lists("-l", "-s"), n == "journalctl" && (strings.Contains(line, "--vacuum") || has(a, "--rotate")):
		e.host("log-tampering", n+" removes or disables audit logs")
	case n == "history" && (short(a, 'c') || short(a, 'w') || short(a, 'd')),
		n == "unset" && slices.Contains(ops, "HISTFILE"),
		n == "set" && regexp.MustCompile(`\+o history`).MatchString(line):
		e.host("log-tampering", "removes or disables shell history")
	case n == "alias" && strings.Contains(line, "="), n == "trap" && len(ops) > 1:
		if n == "trap" {
			e.sub().script(ops[0], input{})
		}
	}
}

func (e *evaluator) permissions(c *command, ops []string) {
	if len(ops) < 1 {
		return
	}
	mode, files := ops[0], ops[1:]
	if c.name == "chattr" || c.name == "setfacl" || has(c.args, "--reference") {
		mode, files = "", ops
	}
	if c.name == "chmod" && regexp.MustCompile(`^[ugoa]*\+[rwxXt]*s|^[2467]\d{3}$`).MatchString(mode) {
		e.host("privileges", "sets the setuid or setgid bit")
	}
	open := regexp.MustCompile(`^0?(777|666|000)$|^(a|o|ugo)?[+=]\w*w|^a-`).MatchString(mode)
	rec := short(c.args, 'R') || has(c.args, "--recursive")
	for _, f := range files {
		e.uncertainRelative(f)
		e.protectMutation(f, true)
		p := e.abs(f)
		if p != "" && e.isSensitive(p) {
			// Tightening your own key files is normal.
			if _, home := e.inHome(p); home && c.name == "chmod" && !rec && regexp.MustCompile(`^0?[467]00$`).MatchString(mode) {
				continue
			}
			e.host("permissions", c.name+" changes "+f)
		} else if rec && open {
			e.ask("permissions", "opens or removes access recursively on "+f)
		}
	}
}
