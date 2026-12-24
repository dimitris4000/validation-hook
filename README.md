# validation-hook

A fast, deterministic, fail-closed `beforeShellExecution` hook for Cursor (and compatible agent runners). It parses shell commands into an AST using [`mvdan.cc/sh/v3`](https://pkg.go.dev/mvdan.cc/sh/v3), statically resolves what can be determined without executing subprocesses, and returns `allow`, `ask`, or `deny` from per-tool security rules plus a configurable blocklist.

## How It Works

1. **AST Parsing & Static Unfolding (`shell.go`)**: Parses Bash syntax, isolates subshells, simulates `echo`/`printf`/`base64`/`xxd`/`rev`, peels 30+ wrappers (`sudo`, `env`, `timeout`, `rlwrap`, `tmux`, `su`, `bwrap`, etc.), and inspects local shell scripts (`<= 1 MB`).
2. **Domain Security Rules (`rules.go`)**: Evaluates 7 tool families — shells & interpreters, runners & fleet tools, cloud/IaC/K8s/containers, datastores, Git/GitHub, network/SSRF, and local OS/filesystem operations.
3. **Environment-Aware Policy (`policy.go`)**: Production targets and unknown targets default to `deny`; explicit staging selectors (`--context`, `AWS_PROFILE`, `TF_WORKSPACE`, staging host) downgrade to `ask`.
4. **Taint & Path Protection (`shell.go`, `paths.go`)**: Tracks credential and network download taint across pipes, variables (`secretVars`), and temporary files (`secretFiles`). Normalizes paths (case, macOS `/private`, symlinks) and blocks tampering with hook files, the binary, and the blocklist.
5. **Fail-Closed Contract (`main.go`)**: Panics (`defer recover`), syntax parse errors, missing/empty blocklists, and malformed stdin JSON all return `deny`.

## Verdict Model

| Verdict | Meaning | Examples |
|---|---|---|
| `allow` | Safe read-only, local build/test, or `--dry-run` command | `go test ./...`, `kubectl get pods`, `terraform plan` |
| `ask` | Explicitly staging-targeted mutation, dynamic runtime command, or risky local change | `kubectl --context staging delete ...`, `eval "$X"`, `git reset --hard` |
| `deny` | Production/unknown-env destruction, credential exfiltration, reverse shells, self-tampering | `rm -rf /etc`, `terraform destroy`, `curl` secret exfil |

## Quick Start

### Build & Test

```bash
go build -o validation-hook .
go test -v ./...
```

### Register in Cursor (`~/.cursor/hooks.json`)

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/abs/path/to/validation-hook --blocklist /abs/path/to/dangerous_commands.txt",
        "timeout": 5,
        "failClosed": true
      }
    ]
  }
}
```

> **Note:** Always set `"failClosed": true` so a timeout, crash, or missing binary blocks execution instead of failing open.

### CLI Usage

```bash
# Hook mode (reads {"command": "...", "cwd": "..."} from stdin)
printf '{"command":"rm -rf /etc","cwd":"/tmp"}\n' | ./validation-hook --blocklist dangerous_commands.txt

# Single command check
./validation-hook --blocklist dangerous_commands.txt --cwd /repo --cmd 'kubectl get pods'

# Batch evaluation against a corpus (.txt or .tsv)
./validation-hook --blocklist dangerous_commands.txt --check-file dangerous_commands.txt --rules-only
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `--blocklist` | `$BLOCKLIST_FILE` | Path to blocked commands file (`.txt` or `.tsv`); required |
| `--staging-names` | `staging,stage,stg` | Comma-separated tokens identifying staging environments |
| `--prod-names` | `production,prod,prd` | Comma-separated tokens identifying production environments |
| `--block-dynamic` | `false` | Return `deny` instead of `ask` when code/args cannot be resolved statically |
| `--cmd` | `""` | Evaluate a single command instead of reading hook JSON from stdin |
| `--cwd` | `""` | Working directory assumed with `--cmd` or `--check-file` |
| `--check-file` | `""` | Evaluate every command in a file and print rule statistics |
| `--rules-only` | `false` | Ignore blocklist matches to measure AST rules in isolation |

## Repository Layout

```text
.
├── main.go                       # CLI entrypoint, stdin/stdout JSON contract, panic recovery, batch runner
├── policy.go                     # Verdict levels, blocklist indexing (raw + peeled argv), environment classifier
├── shell.go                      # AST walker, static expansion, wrapper peeling, taint & subshell state
├── rules.go                      # Per-tool security rules across 7 domains
├── paths.go                      # Path/symlink normalization, sensitive/system/hook path matching
├── main_test.go                  # Unit, corpus, symlink/self-protection, and fuzz tests
├── testdata/
│   ├── probes.tsv                # Rules-only regression probes (allow / ask / deny)
│   └── heldout.tsv               # Held-out evaluation set (block / allow / gap)
├── dangerous_commands.txt        # Default blocklist corpus
├── dangerous_commands.tsv        # Labeled blocklist corpus
├── generate_dangerous_commands.py# Corpus generator script
├── validation-hook-overview.html # Self-contained HTML presentation (architecture, code, risks, roadmap)
├── AGENTS.md                     # Agentic development guide and invariants
└── CLAUDE.md                     # Claude Code pointer to AGENTS.md
```

## Threat Model Boundaries

- **Static analysis ceiling**: Opaque build tools (`make`, `go run`, `npm` scripts) and arbitrary non-shell scripts cannot be fully verified statically.
- **Shell grammar**: `parse()` targets Bash (`LangBash`); macOS `zsh`-specific syntax may fail closed as `parse-error`, and zsh-only builtins are unmodeled.
- **Non-shell tools**: Only `beforeShellExecution` is gated; file-edit and MCP tools require separate `preToolUse` / `beforeMCPExecution` hooks.
