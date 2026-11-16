# Security policy

Gödel Tally handles security telemetry and connector credentials. Please do not open a public issue,
discussion, or pull request for a suspected vulnerability.

## Reporting a vulnerability

Email **security@godel-labs.ai** with the subject `Tally security report`. Include, when available:

- the affected commit, tag, endpoint, or component;
- impact and required access;
- a minimal sanitized reproduction;
- suggested mitigation;
- whether the issue is already public; and
- a safe way to contact you.

Do not send customer data, source logs, credentials, prompts, responses, documents, private keys, or
live exploit traffic. Use synthetic fixtures and redacted diagnostics. If a file is essential,
describe it first and wait for a secure transfer method.

Maintainers will coordinate validation, remediation, release timing, and disclosure with the
reporter. Please allow a reasonable remediation window before public disclosure.

## Supported versions

Tally is pre-1.0 (Alpha). Security fixes are made on `main` and released in the next version.

| Version | Supported |
| --- | --- |
| Latest release (currently 0.1.6) | Yes: receives security fixes |
| Older 0.1.x releases | No: upgrade to the latest release |
| `main` | Yes: fixes land here first; not a stable release |

A fuller support policy (how long each minor version is maintained) will be published with 1.0.

## Deployment boundary

Standalone Tally requires user authentication and serves TLS directly in `tallyd`. The native
installer and optional Compose deployment publish `127.0.0.1:2357` by default. A shared or remote deployment should use a trusted certificate,
network access controls, production PostgreSQL credentials, managed secret storage, backups,
and monitoring.

Keep `TALLY_SECRET_KEY` stable and private. Rotating it makes existing connector credentials
undecryptable until they are entered again.
