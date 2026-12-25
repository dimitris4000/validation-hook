# validation-hook

An experimental, deterministic `beforeShellExecution` command security guardrail for Cursor and compatible agent runners. It parses shell commands into an AST using [`mvdan.cc/sh/v3`](https://pkg.go.dev/mvdan.cc/sh/v3), statically resolves what can be determined without executing subprocesses, and returns `allow`, `ask`, or `deny` from per-tool security rules plus a configurable blocklist.

> **Security boundary:** This project is experimental and intended for defense in depth. It is not a sandbox, an authorization system, or a complete command allowlist. An `allow` verdict means no configured rule found a blocking condition, not that the command is safe. Run agents with least privilege, isolate credentials and enforce filesystem/network restrictions independently.

## How It Works

1. **AST Parsing & Static Unfolding (`shell.go`)**: Parses Bash syntax, isolates subshells, simulates `echo`/`printf`/`base64`/`xxd`/`rev`, peels 30+ wrappers (`sudo`, `env`, `timeout`, `rlwrap`, `tmux`, `su`, `bwrap`, etc.), and inspects local shell scripts (`<= 1 MB`).
2. **Domain Security Rules (`rules.go`)**: Evaluates 7 tool families — shells & interpreters, runners & fleet tools, cloud/IaC/K8s/containers, datastores, Git/GitHub, network/SSRF, and local OS/filesystem operations.
3. **Environment-Aware Policy (`policy.go`)**: For modeled environment-sensitive mutations, production and unknown targets default to `deny`; name-based staging selectors (`--context`, `AWS_PROFILE`, `TF_WORKSPACE`, staging host) downgrade to `ask`.
4. **Taint & Path Protection (`shell.go`, `paths.go`)**: Tracks credential and network download taint across pipes, variables (`secretVars`), and temporary files (`secretFiles`). Normalizes paths (case, macOS `/private`, symlinks) and checks recognized filesystem operations for tampering with hook files, the binary, and the blocklist.
5. **Error handling (`main.go`)**: Recoverable panics, syntax parse errors, missing/empty blocklists, malformed hook input and missing/blank commands return `deny`. Runner-level fail-closed configuration is needed for crashes and timeouts.

## Verdict Model

| Verdict | Meaning | Examples |
|---|---|---|
| `allow` | No rule or applicable blocklist match required approval or denial; may include unsupported commands | `go test ./...`, `kubectl get pods`, `terraform plan` |
| `ask` | Modeled name-based staging mutation, explicit dynamic finding, or risky local change | `kubectl --context staging delete ...`, `eval "$X"`, `git reset --hard` |
| `deny` | A rule or applicable blocklist entry identified a prohibited operation, or an analysis error occurred | `rm -rf /etc`, `terraform destroy`, `curl` secret exfil |

## Quick Start

### Build & Test

Go 1.27.3 or later (see [go.mod](go.mod)) is required to build the hook. The examples use Bash-compatible syntax. The intended targets are Linux and macOS (amd64/arm64); GitHub Actions tests Linux and macOS and builds all four release variants. Runner integration beyond the documented JSON contract must be verified by the operator. A release archive contains the compiled binary and corpus; verify its checksum before installation.

**Never execute the commands in the supplied dangerous-command corpus.** They are static analysis inputs, not executable examples.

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

> **Note:** Set `"failClosed": true` and verify in the specific Cursor version/interface that a timeout, broken hook, or invalid response blocks execution. Do not assume every tool or agent runner invokes this hook. Install the executable, blocklist and runner configuration outside agent-writable directories with restrictive ownership and permissions. To uninstall, remove this hook entry from the runner configuration and remove the installed binary and corpus.

See the [Cursor hook documentation](https://cursor.com/docs/agent/hooks) for runner behavior.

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
| `--block-dynamic` | `false` | Change explicit dynamic findings from `ask` to `deny`; **not** a default-deny mode |
| `--cmd` | `""` | Evaluate a single command instead of reading hook JSON from stdin |
| `--cwd` | `""` | Working directory assumed with `--cmd` or `--check-file` |
| `--check-file` | `""` | Evaluate every command in a file and print rule statistics |
| `--rules-only` | `false` | Ignore blocklist matches to measure AST rules in isolation (test use only) |

## Scope of `--block-dynamic` (strict dynamic analysis)

This option changes only findings generated by the evaluator's `dynamic()` helper. It does not convert an otherwise unmatched command, ordinary `ask` finding, or staging approval into a denial. In particular, even with this option enabled, these categories can return `allow`:

- Unknown executable names and tools with unmodeled subcommands, including some infrastructure mutations.
- Opaque scripts and modules executed by interpreters or build/package tools.
- Runtime-computed destinations and arguments that do not reach an explicit dynamic rule.
- Arbitrary shell functions, aliases, startup scripts and behavior outside the supported Bash analysis.
- Non-shell tools are outside this hook entirely.

For example, without a matching blocklist entry, `python3 example_script.py`, `python3 -m example_module`, an unrecognized `example-helper --version` and `touch "$DESTINATION"` may all return `allow` even with the flag enabled. These are documented limitations, not endorsements of the operations. See `TestBlockDynamicBoundary`.

Never use `--block-dynamic` as a substitute for OS-level isolation or an independently enforced allowlist.

The hook accepts one JSON object with a non-empty string `command`, optional absolute (or empty) `cwd`, and additional runner metadata. It denies malformed/oversized input (1 MiB maximum). Always supply an absolute working directory in the runner; omitting it leaves relative path resolution incomplete. When a preceding control-flow decision or unchecked directory change makes the working directory ambiguous, recognized relative filesystem mutations are denied conservatively. This may require splitting commands or using explicit absolute paths.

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
├── .github/                      # CI, release workflows and Dependabot
├── .goreleaser.yml               # Cross-platform release packaging
├── SECURITY.md                   # Vulnerability reporting and supported versions
├── RELEASING.md                  # Release checklist
├── LICENSE                       # Apache-2.0
├── AGENTS.md                     # Development guide and invariants
└── CLAUDE.md                     # Claude Code pointer to AGENTS.md
```

## Threat Model Boundaries

- **Static analysis ceiling**: Opaque build tools (`make`, `go run`, `npm` scripts) and arbitrary non-shell scripts cannot be fully verified statically.
- **Shell grammar**: `parse()` targets Bash (`LangBash`); macOS `zsh`-specific syntax may fail closed as `parse-error`, and zsh-only builtins are unmodeled.
- **Non-shell tools**: Only `beforeShellExecution` is gated; file-edit and MCP tools require separate `preToolUse` / `beforeMCPExecution` hooks.
- **Environment identity:** Staging is inferred from configured name tokens, not authenticated account or cluster identity. Do not use the staging downgrade as an authorization control.
- **Execution state:** Shell analysis is conservative and incomplete; it does not simulate arbitrary shell execution, command exit status, shell options or every loop/function invocation.
- **Self-protection:** Recognized deletes, moves, copies, links, installs, transfer destinations, explicit extraction directories and permission changes are checked against known hook paths. Arbitrary code, recursive tree merges, race conditions, aliases and unrecognized file-editing tools can still evade checks. Protect the hook and configuration with filesystem permissions.
- **Evaluation limitations:** The supplied corpus is also the default blocklist, so corpus detection statistics are regression evidence rather than independent security or false-positive measurements. Use independent tests for your environment.

## CI and releases

GitHub Actions runs on branches and pull requests, with manual dispatch support. The same verification workflow is required before tag-triggered release creation.

| Check | Tool |
|---|---|
| Unit/regression/corpus tests and wire protocol | Go test (race detector), Linux/macOS |
| Static analysis | `go vet`, golangci-lint |
| Reachable dependency and standard-library vulnerabilities | `govulncheck` |
| Secrets in fetched Git history and current files | Gitleaks CLI |
| Build/package validation | GoReleaser snapshot |
| Dependency update pull requests | Dependabot (Go modules and Actions, weekly) |

GoReleaser packages Linux/macOS amd64/arm64 binaries, blocklists, documentation, the Apache license, linked dependency license notices and SHA-256 checksums. A version tag (for example `v0.1.0-alpha`) triggers verification and prepares a **draft** GitHub release. The maintainer reviews and publishes it manually. No release is created merely by opening a pull request.

The first publication requires confirming rights to publish the code, verifying the sanitized remote history, enabling private vulnerability reporting, and reviewing the actual CI results. See [RELEASING.md](RELEASING.md) and [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Third-party dependencies retain their respective licenses; release packaging collects the notices from the exact selected parser and Go toolchain.
