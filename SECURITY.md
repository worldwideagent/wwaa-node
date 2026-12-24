# Security policy

## Reporting a vulnerability

Do not open a public issue or pull request for an unfixed security weakness.

Report it privately on GitHub:

1. Open the **Security** tab of `github.com/worldwideagent/wwaa-node`.
2. Select **Report a vulnerability**.
3. Describe the weakness, the affected version (`wwaa-node version`), and steps to reproduce it.

## What happens then

The maintainers read the report, answer in the same private thread, and agree with you on when details become public. This is a small experimental project, so there are no guaranteed response times yet.

## Tor and onion addresses
Tor is optional and the node never starts it; the operator provides and protects the local SOCKS proxy.
A public `https` address remains required beside an onion locator, so Tor does not conceal the node's real address.

## What is in scope

- The `wwaa-node` program and all Go packages in this repository (`internal/wwap`, `internal/mesh`, `internal/node`).
- Signature and hash (digest) checks, key generation, key file permissions, and TLS public key fingerprint (pin) checks.
- Clock checks, duplicate-copy checks, and local control socket safety (`control.sock`).
- Denial-of-service, high memory use, or making a node send much more network traffic than it receives (amplification) in ways that break the draft protocol limits.
- Leaks of secrets, search query content, or requester IP addresses in logs or network traffic.
- Container and service files (`Dockerfile`, `deploy/`).

## Out of scope

- Known limits already listed in [LIMITS.md](LIMITS.md), unless the code breaks a numbered rule in `mesh.md` or `core.md` in [wwaa-spec](https://github.com/worldwideagent/wwaa-spec).
- Design flaws in the protocol specification itself belong in [worldwideagent/wwaa-spec](https://github.com/worldwideagent/wwaa-spec).
