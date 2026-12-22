# Security policy

This project has not had an independent security review. Read
[docs/threat-model.md](docs/threat-model.md) for what it does and does not
protect against before you rely on it.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
"Report a vulnerability" option on the repository's **Security** tab instead of
opening a public issue. Include the version or commit, what you observed, and
steps to reproduce it.

## Scope

In scope: signature verification, document validation, replay and expiry
handling, and key and serial handling in the CLI.

Out of scope: compromise of the machine that holds the private key, and
anything the threat model already lists as a non-goal.
