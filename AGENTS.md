# AGENTS.md — Agentic Development Guide

This repository contains `validation-hook`, a single-package Go `beforeShellExecution` security hook (`mvdan.cc/sh/v3`). Follow these conventions and invariants when modifying code or adding rules.

## Build, Test & Verification Commands

```bash
# Run all unit, probe, held-out, corpus, and seed fuzz tests
go test -v ./...

# Build the local binary (gitignored; referenced by ~/.cursor/hooks.json)
go build -o validation-hook .

# Run fuzzing briefly after parser/evaluator changes
go test -fuzz=FuzzCheck -fuzztime=10s

# Measure AST rules in isolation against the dangerous commands corpus
./validation-hook --blocklist dangerous_commands.txt --check-file dangerous_commands.txt --rules-only
```

Always run `go test -v ./...` and rebuild `./validation-hook` after any `.go` change so the installed hook binary stays in sync.

## Architecture Map

- `main.go` — Hook JSON wire protocol (`HookInput`/`HookOutput`), CLI flags, `defer recover()` fail-closed guard, `batch()` stats mode.
- `policy.go` — `Level` (`Allow < Ask < Deny`), `Finding`, `Policy`, `LoadBlocklist` (indexes `squash(cmd)` and peeled simple-command `argvKey`), `environment()` staging/prod classifier, `parse()`.
- `shell.go` — `evaluator` AST walker, static expansion (`echo`, `printf`, `base64`, `xxd`, `rev`), `peel()` wrappers, `taint()` / `nestedTaint()`, `secretVars` / `secretFiles`, subshell & branch state.
- `rules.go` — Per-tool dispatch (`rules()`) and domain handlers (`shell`, `interpreter`, `runners`, `infra`, `kubectl`, `terraform`, `aws`, `containers`, `datastores`, `sql`, `forge`, `push`, `github`, `network`, `system`, `permissions`).
- `paths.go` — `normPath`, `resolveSymlinks`, `abs`, `isSensitive`, `remove`, `write`, `hookFile` protection.
- `main_test.go` + `testdata/probes.tsv` + `testdata/heldout.tsv` — Regression and held-out test suites.

## Non-Negotiable Invariants

1. **Fail-Closed on Analysis Errors**: Recoverable panics, syntax parse errors, missing/empty blocklists, invalid JSON or missing/blank command, and recursion depth > `maxDepth` (8) must return `Deny`. Never silently fall through to `Allow` on error. Unmodeled commands can still be allowed; `--block-dynamic` only escalates explicit dynamic findings.
2. **Flag Parsing Discipline**: Never match CLI flags only by exact equality (`slices.Contains(flags, a)`) when a tool accepts attached short flags (`-c'...'`, `-ckey=val`) or `flag=value`. Use `values()`, `has()`, `short()`, and `operands()`, and guard `--dry-run=false` / `--dry-run=none`.
3. **Subshell & Branching Isolation**:
   - `*syntax.Subshell` must evaluate on `e.sub()` so `cd` and variable assignments do not leak to the parent.
   - Sequential assignments overwrite the previous value. Merge conditional alternatives conservatively, isolate pipelines/background jobs and substitutions, and never assume an unchecked directory change succeeded. Deny recognized relative mutations when cwd becomes ambiguous.
4. **Multi-Step Taint Propagation**: Credential taint (`secret`) and network download taint (`fetched`) must propagate across pipes (`input`), variables (`secretVars` checked in `ParamExp`), and files (`secretFiles` / `written` via redirects, `cp`, `mv`, `tee`).
5. **Environment Classification**: For modeled environment-sensitive mutations, production named anywhere -> `Deny`. Unknown environment -> `Deny`. Only true target selectors (never arbitrary `-var foo=staging` or `user@` in `ssh`) may downgrade to `Ask` (`staging`). A staging command in a compound line must never downgrade a separate blocklisted command (`listedNonStaging`). Names are heuristic selectors, not authenticated target identities.
6. **Self-Protection & Symlinks**:
   - `mv`, `chmod`, `chown`, and recursive `rm` must check `within(own, p)` (not just `own == p`) against `e.pol.protected`.
   - Protect `.cursor/hooks*` and `.claude/settings*.json` via `protectMutation`, including effective directory-copy destinations and known configuration parent directories. The OS must independently protect all hook files.
   - `resolveSymlinks` resolves existing paths and existing parent directories only, and skips non-existent `e.pol.home` (prevents macOS `/home` autofs stalls in tests and runtime).
7. **Brace-Bomb Guard**: Keep the brace/range expansion guard in `fields()` operating on the rendered AST string (`b.String()`), never gated on `w.Lit() != ""`.

## Workflow for Adding or Tightening Rules

1. **Test first**: Add failing cases to `testdata/probes.tsv` (which runs rules-only without a blocklist) or `main_test.go` (for filesystem, symlink, blocklist, or `--block-dynamic` behavior). Include at least one benign everyday command if the rule risks false positives.
2. **Implement minimally**: Prefer extending existing helpers (`values`, `operands`, `wrappers`, `environment`) over ad-hoc regexes.
3. **Verify**: Run `go test -v ./...` and check that `TestProbes`, `TestHeldout`, and `TestCorpus` all pass in <1s.
4. **Rebuild**: Run `go build -o validation-hook .` (binary is gitignored).

## Git Hygiene

- Use **Conventional Commits** (`type(scope): summary`, e.g. `fix(rules): ...`, `feat(shell): ...`, `test(probes): ...`).
- Never commit compiled binaries (`/validation-hook`, `*.exe`, `*.test`, `*.out` are in `.gitignore`).
- Keep commit messages and PRs free of AI-attribution lines.
