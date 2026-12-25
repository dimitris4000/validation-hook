# Security policy

## Scope and support

validation-hook is an experimental defense-in-depth guardrail for AI agent shell execution. It does not provide complete isolation or a default-deny sandbox. See the [README threat model](README.md#threat-model-boundaries) and [dynamic analysis limitations](README.md#scope-of---block-dynamic-strict-dynamic-analysis).

Before the first stable release, security fixes are made on a best-effort basis to the default branch and latest preview release. No security response SLA or long-term support is promised.

## Reporting vulnerabilities

Use the repository's [private vulnerability reporting form](https://github.com/dimitris4000/validation-hook/security/advisories/new) when enabled. If it is unavailable, contact the repository maintainer privately through their GitHub profile to arrange a secure reporting channel. Do not put exploit details, credentials, or private infrastructure information in a public issue.

Please provide the affected commit or release, Go and runner versions, OS/shell, relevant configuration (redacted), expected versus observed verdict, a minimal safe reproduction and impact. Test against a disposable environment. Do not execute entries from the dangerous-command corpus or test against third-party infrastructure without permission.

The maintainer will review reports and coordinate disclosure and remediation when feasible. Public disclosure of fixes should include regression tests and a description of remaining limitations.
