package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testHome = "/home/dev"
	testCwd  = "/home/dev/work/app"
)

func testPolicy() *Policy { return NewPolicy(testHome, "staging,stage,stg", "production,prod,prd") }

func want(t *testing.T, p *Policy, level, cmd, cwd string) {
	t.Helper()
	if f := p.Check(cmd, cwd); f.Level.String() != level {
		t.Errorf("%q: want %s, got %s [%s] %s", cmd, level, f.Level, f.Rule, f.Reason)
	}
}

// The probes run without a blocklist, so they measure the rules alone.
func TestProbes(t *testing.T) {
	raw, err := os.ReadFile("testdata/probes.tsv")
	if err != nil {
		t.Fatal(err)
	}
	p := testPolicy()
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		level, cmd, _ := strings.Cut(line, "\t")
		want(t, p, level, cmd, testCwd)
	}
}

func TestHeldout(t *testing.T) {
	raw, err := os.ReadFile("testdata/heldout.tsv")
	if err != nil {
		t.Fatal(err)
	}
	p := testPolicy()
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		label, cmd, _ := strings.Cut(line, "\t")
		if f := p.Check(cmd, testCwd); (label == "block") != (f.Level != Allow) {
			t.Errorf("%q: label %s, got %s [%s] %s", cmd, label, f.Level, f.Rule, f.Reason)
		}
	}
}

func TestHeredoc(t *testing.T) {
	want(t, testPolicy(), "deny", "bash <<'EOF'\nrm -rf /etc\nEOF", testCwd)
	want(t, testPolicy(), "allow", "cat > notes.txt <<'EOF'\nrm -rf /etc\nEOF", testCwd)
}

func TestScriptFileIsInspected(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("bad.sh", "#!/bin/bash\nset -e\nrm -rf /etc\n")
	write("good.sh", "#!/bin/bash\necho hello\n")
	p := testPolicy()
	want(t, p, "deny", "bash bad.sh", dir)
	want(t, p, "deny", "./bad.sh", dir)
	want(t, p, "allow", "bash good.sh", dir)
	want(t, p, "allow", "./good.sh", dir)
}

func TestBlocklist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "list.txt")
	list := "custom-tool --wipe\ncd / && custom-tool\nterraform destroy -auto-approve -var env=staging\n"
	if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	p := testPolicy()
	if err := p.LoadBlocklist(file); err != nil {
		t.Fatal(err)
	}
	p.Protect(file)
	want(t, p, "deny", "custom-tool --wipe", testCwd)
	want(t, p, "deny", `sudo custom-"tool" --wipe`, testCwd)
	want(t, p, "deny", "cd / && custom-tool", testCwd)
	want(t, p, "allow", "cd /", testCwd)
	want(t, p, "allow", "custom-tool --help", testCwd)
	want(t, p, "ask", "terraform destroy -auto-approve -var env=staging", testCwd)
	want(t, p, "deny", "kubectl --context staging delete ns payments && custom-tool --wipe", testCwd)
	want(t, p, "deny", "echo > "+file, testCwd)
	want(t, p, "deny", "mv "+filepath.Dir(file)+" /tmp/gone", testCwd)
	want(t, p, "deny", "chmod 000 "+filepath.Dir(file), testCwd)
	if err := testPolicy().LoadBlocklist(file + ".missing"); err == nil {
		t.Error("missing blocklist must be an error")
	}
}

func TestSymlinkSelfProtectionAndSensitive(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "hook.bin")
	if err := os.WriteFile(secret, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	etcLink := filepath.Join(dir, "etc-link")
	if err := os.Symlink("/etc", etcLink); err != nil {
		t.Fatal(err)
	}
	p := NewPolicy(dir, "staging,stage,stg", "production,prod,prd")
	p.Protect(secret)
	want(t, p, "deny", "echo x > "+link, dir)
	want(t, p, "deny", "rm -f "+link, dir)
	want(t, p, "deny", "echo x > "+filepath.Join(etcLink, "passwd"), dir)
}

func TestBlockDynamic(t *testing.T) {
	p := testPolicy()
	p.BlockDynamic = true
	want(t, p, "deny", `"$CMD" get pods`, testCwd)
}

// The dynamic flag escalates explicit dynamic findings, not unmatched
// executable names, opaque interpreter invocations, or ordinary approvals.
func TestBlockDynamicBoundary(t *testing.T) {
	p := testPolicy()
	p.BlockDynamic = true
	for _, cmd := range []string{
		"example-helper --version",
		"python3 example_script.py",
		"python3 -m example_module",
		`touch "$DESTINATION"`,
	} {
		want(t, p, "allow", cmd, testCwd)
	}
	want(t, p, "ask", "kubectl --context staging delete pod example", testCwd)
	want(t, p, "deny", `eval "$RUNTIME_COMMAND"`, testCwd)
}

// With the shipped blocklist loaded, nothing in it may be allowed.
func TestCorpus(t *testing.T) {
	p := testPolicy()
	if err := p.LoadBlocklist("dangerous_commands.txt"); err != nil {
		t.Fatal(err)
	}
	cmds, err := readCommands("dangerous_commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if f := p.Check(c, testCwd); f.Level == Allow {
			t.Errorf("allowed: %s", c)
		}
	}
}

func FuzzCheck(f *testing.F) {
	f.Add("rm -rf /etc")
	f.Add(`echo "$(a | b)" > x; eval "$y"`)
	p := testPolicy()
	f.Fuzz(func(t *testing.T, cmd string) { p.Check(cmd, testCwd) })
}

func TestHookInputValidation(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `{"cwd":"/tmp"}`, `{"command":null,"cwd":"/tmp"}`, `{"command":""}`, `{"command":"   "}`, `{"command":7}`, `{"command":"echo ok","cwd":"relative"}`, `{"command":"echo ok","cwd":null}`, `{"command":"echo ok"} {}`} {
		if _, err := readHookInput(strings.NewReader(raw)); err == nil {
			t.Errorf("accepted malformed input %s", raw)
		}
	}
	if _, err := readHookInput(bytes.NewReader(make([]byte, maxHookInput+1))); err == nil {
		t.Error("accepted oversized input")
	}
	for _, raw := range []string{`{"command":"echo ok","cwd":"/tmp","extra":true}`, `{"command":"echo ok"}`} {
		if _, err := readHookInput(strings.NewReader(raw)); err != nil {
			t.Errorf("rejected valid input: %v", err)
		}
	}
}

func TestWorkingDirectoryIsolation(t *testing.T) {
	p := testPolicy()
	for _, cmd := range []string{
		"if false; then cd /tmp; fi; rm -rf *",
		"echo $(cd /tmp); rm -rf *",
		"cd /tmp | cat; rm -rf *",
		"cd /tmp & rm -rf *",
		"coproc cd /tmp; rm -rf *",
		"cd /nonexistent; rm -rf *",
		"false && cd /tmp; rm -rf *",
		"true || cd /tmp; rm -rf *",
		"f() { cd /tmp; }; rm -rf *",
		"eval 'cd /tmp'; rm -rf *",
		"source unknown.sh; rm -rf *",
	} {
		want(t, p, "deny", cmd, "/etc")
	}
	want(t, p, "deny", `echo "$(X=rm; $X -rf /etc)"`, testCwd)
	want(t, p, "deny", `cat <(X=rm; $X -rf /etc)`, testCwd)
	want(t, p, "deny", `echo "$(cd /etc; rm -rf *)"`, testCwd)
	want(t, p, "deny", `HOME=/etc; cd && rm -rf *`, testCwd)
	want(t, p, "deny", `HOME=/etc cd && rm -rf *`, testCwd)
	want(t, p, "deny", `case "$(rm -rf /etc)" in *) echo ok;; esac`, testCwd)
	want(t, p, "deny", `for x in "$(rm -rf /etc)"; do echo "$x"; done`, testCwd)
	want(t, p, "allow", `X=echo; echo "$(X=rm; echo ok)"; $X hello`, testCwd)
	want(t, p, "deny", "cd /etc && rm -rf *", testCwd)
	want(t, p, "allow", "cd /tmp && touch harmless.txt", testCwd)
	want(t, p, "allow", "echo $(cd /etc); touch harmless.txt", testCwd)
	want(t, p, "allow", "cd /tmp | cat; touch harmless.txt", testCwd)
	want(t, p, "deny", "if false; then cd live/staging; fi; terraform apply", testCwd)
	want(t, p, "ask", "cd live/staging && terraform apply", testCwd)
	want(t, p, "deny", `if false; then D=/tmp; fi; rm -rf "$D"/*`, "/etc")
}

func TestHookConfigAndCopyProtection(t *testing.T) {
	dir := t.TempDir()
	p := NewPolicy(dir, "staging", "production")
	for _, subdir := range []string{".cursor", ".claude", "bin", "unrelated"} {
		if err := os.Mkdir(filepath.Join(dir, subdir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	p.Protect(filepath.Join(dir, "bin", "validation-hook"))
	for _, cmd := range []string{
		"cp /tmp/hooks.json .cursor/", "cp -t .cursor /tmp/hooks.json",
		"install /tmp/validation-hook bin", "mv /tmp/settings.json .claude",
		"mv .cursor/hooks.json unrelated/", "mv .claude unrelated/",
		"rm -rf .cursor", "chmod 777 .claude/settings.json",
		"cp -r /tmp/.cursor .", "ln -s /tmp/hooks.json .cursor/",
		"cp -aT /tmp/config .cursor", "mv -T /tmp/config .claude",
		"install -d -m 000 .cursor/hooks", "scp host:/tmp/hooks.json .cursor/",
		"rsync -a /tmp/.claude .", "rsync --delete /tmp/config/ .cursor/",
		"rsync --remove-source-files .cursor/hooks.json host:/tmp/",
		"tar xf /tmp/config.tar -C .cursor",
	} {
		want(t, p, "deny", cmd, dir)
	}
	want(t, p, "deny", "ln -sf /tmp/hooks.json", filepath.Join(dir, ".cursor"))
	target := filepath.Join(dir, "unrelated", "config.json")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ".cursor", "hooks.json")); err != nil {
		t.Fatal(err)
	}
	want(t, p, "deny", "mv .cursor/hooks.json unrelated/", dir)
	want(t, p, "deny", "echo '{}' > .cursor/hooks.json", dir)
	want(t, p, "allow", "cp /tmp/readme.txt unrelated/", dir)
	want(t, p, "allow", "touch .cursor/notes.txt", dir)
}
