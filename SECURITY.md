# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | Yes       |
| < 0.3   | Best effort |

## Reporting a vulnerability

This is an educational heuristic tool. It does not store or transmit user data beyond the network requests it makes (redirect resolution and optional RDAP lookups).

If you find a security issue in the tool itself (for example SSRF in the redirect follower, or unexpected behavior that could be abused):

1. **Do not** open a public issue with exploit details.
2. Open a private security advisory on GitHub, or contact the maintainer via the profile.

We will acknowledge reports and aim to fix confirmed issues promptly.

## Scope notes

- The tool intentionally makes outbound HTTP requests when resolving redirects or checking domain age. Use `--offline` / `--no-resolve` / `--no-age` when you need fully offline analysis.
- Private/reserved IP ranges are blocked in the redirect resolver as a basic SSRF mitigation.
