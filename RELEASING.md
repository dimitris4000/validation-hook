# Release checklist

This is an experimental release process. The checks below are prerequisites to public publication, not evidence that the implementation is a security boundary.

## One-time maintainer tasks

- Confirm ownership and authorization to release the source, history, documentation, and test data under Apache-2.0 (including any employer or third-party rights). The license file does not establish ownership.
- Verify that the canonical GitHub repository and every remotely accessible branch/tag contain only the intended sanitized history. Review forks, pull requests, caches and old clones separately. Do not overwrite an unexpected remote branch.
- Enable GitHub private vulnerability reporting and verify the link in SECURITY.md. Set branch protection to require the CI jobs. Enable Dependabot version/security updates.
- Review Gitleaks findings, dependency notices, and the exact-version CI run. Resolve failures rather than bypassing them. Confirm hook integration with the supported runner version and interface.

## Each release

1. Review the diff, known limitations, dependency versions and licenses. Check that the README and security policy reflect the implementation.
2. Run `go test -race -v ./...`, `go vet ./...`, `golangci-lint run`, `govulncheck ./...` and `gitleaks git --log-opts="--all --full-history -m" --redact .`. Verify corpus reproducibility with `python3 generate_dangerous_commands.py` and `git diff --exit-code -- dangerous_commands.txt dangerous_commands.tsv`.
3. Run `goreleaser release --snapshot --clean` from a clean checkout. Inspect the archives, third-party notices, checksums and binary behavior. No release is uploaded in snapshot mode.
4. Push a reviewed semantic-version tag such as `v0.1.0-alpha` only after all checks pass. The release workflow repeats CI before granting its release job permission to create a draft release.
5. Inspect the draft release and independently verify the packaged artifacts, then publish manually.

The CLI tool versions are pinned in the workflows; action major-version tags are managed by Dependabot (update the explicit CLI versions as needed). Dependabot proposes updates for application Go modules and GitHub Actions; review those PRs before merging. Do not execute any corpus command as part of testing.
