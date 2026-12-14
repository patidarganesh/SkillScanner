# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |

## Reporting a Vulnerability

We appreciate responsible disclosure of security vulnerabilities in **SkillScanner**.

Please **do not** disclose unpatched security vulnerabilities publicly before a fix is available. Instead:

1. Report the issue privately via [GitHub Security Advisories](https://github.com/patidarganesh/SkillScanner/security/advisories/new).
2. Include clear reproduction steps, affected endpoint/file, impact assessment, and (if possible) a minimal proof of concept.

### Response Expectations

- We aim to acknowledge reports within **72 hours**.
- Confirmed issues will be patched on `main` with regression tests, and reporters will be credited in the advisory/release notes if desired.

## Safe Testing Guidelines

- Test against local instances only (`127.0.0.1` / `localhost`).
- Do not perform automated high-volume scanning or send third-party secrets/API keys during testing.
