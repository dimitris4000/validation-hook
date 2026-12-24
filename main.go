// Command validation-hook is a beforeShellExecution hook. It parses a bash
// command, resolves what can be resolved statically, and answers allow, ask or
// deny from per-tool rules plus a configurable list of blocked commands.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// HookInput is the subset of the hook's stdin JSON that is used.
type HookInput struct {
	Command string `json:"command"`
	Cwd     string `json:"cwd"`
}

// HookOutput is the hook's stdout JSON.
type HookOutput struct {
	Permission   string `json:"permission"`
	UserMessage  string `json:"user_message,omitempty"`
	AgentMessage string `json:"agent_message,omitempty"`
}

func main() {
	// A bug in a rule must not turn into an allow.
	defer func() {
		if r := recover(); r != nil {
			respond(Finding{Level: Deny, Rule: "internal-error", Reason: fmt.Sprint(r)})
		}
	}()

	blocklist := flag.String("blocklist", os.Getenv("BLOCKLIST_FILE"), "blocked commands file, .txt or .tsv (default $BLOCKLIST_FILE)")
	staging := flag.String("staging-names", "staging,stage,stg", "comma-separated name parts that identify staging")
	prod := flag.String("prod-names", "production,prod,prd", "comma-separated name parts that identify production")
	blockDynamic := flag.Bool("block-dynamic", false, "deny, instead of ask, when code cannot be resolved statically")
	cmd := flag.String("cmd", "", "check this command instead of reading hook JSON from stdin")
	cwd := flag.String("cwd", "", "working directory to assume with --cmd or --check-file")
	checkFile := flag.String("check-file", "", "check every command in a file and print statistics")
	rulesOnly := flag.Bool("rules-only", false, "ignore blocklist matches, to measure the rules on their own")
	flag.Parse()

	if *blocklist == "" {
		respond(Finding{Level: Deny, Rule: "config-error", Reason: "--blocklist or $BLOCKLIST_FILE is required"})
		return
	}
	home, _ := os.UserHomeDir()
	pol := NewPolicy(home, *staging, *prod)
	pol.BlockDynamic = *blockDynamic
	if err := pol.LoadBlocklist(*blocklist); err != nil {
		respond(Finding{Level: Deny, Rule: "config-error", Reason: err.Error()})
		return
	}
	pol.RulesOnly = *rulesOnly
	pol.Protect(*blocklist)
	if exe, err := os.Executable(); err == nil {
		pol.Protect(exe)
	}

	if *checkFile != "" {
		if err := batch(pol, *checkFile, *cwd); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	in := HookInput{Command: *cmd, Cwd: *cwd}
	if *cmd == "" {
		raw, err := io.ReadAll(os.Stdin)
		if err == nil {
			err = json.Unmarshal(raw, &in)
		}
		if err != nil {
			respond(Finding{Level: Deny, Rule: "invalid-input", Reason: err.Error()})
			return
		}
	}
	respond(pol.Check(in.Command, in.Cwd))
}

func respond(f Finding) {
	out := HookOutput{Permission: f.Level.String()}
	if f.Level != Allow {
		msg := fmt.Sprintf("validation-hook: %s [%s] %s", f.Level, f.Rule, f.Reason)
		out.UserMessage, out.AgentMessage = msg, msg
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}

func batch(pol *Policy, path, cwd string) error {
	cmds, err := readCommands(path)
	if err != nil {
		return err
	}
	levels := map[Level]int{}
	rules := map[string]int{}
	var allowed []string
	for _, c := range cmds {
		f := pol.Check(c, cwd)
		levels[f.Level]++
		if f.Level == Allow {
			allowed = append(allowed, c)
		} else {
			rules[f.Level.String()+" "+f.Rule]++
		}
	}
	fmt.Printf("checked %d: deny %d, ask %d, allow %d\n", len(cmds), levels[Deny], levels[Ask], levels[Allow])
	names := make([]string, 0, len(rules))
	for n := range rules {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return rules[names[i]] > rules[names[j]] })
	for _, n := range names {
		fmt.Printf("  %5d  %s\n", rules[n], n)
	}
	if len(allowed) > 0 {
		fmt.Println("allowed:")
		for _, c := range allowed {
			fmt.Println("  " + c)
		}
	}
	return nil
}

// readCommands reads one command per line. A .tsv has the command after the
// first tab. Blank lines and lines starting with # are skipped.
func readCommands(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tsv := strings.EqualFold(filepath.Ext(path), ".tsv")
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if tsv {
			if _, rest, ok := strings.Cut(line, "\t"); ok {
				line = strings.TrimSpace(rest)
			}
		}
		out = append(out, line)
	}
	return out, sc.Err()
}
