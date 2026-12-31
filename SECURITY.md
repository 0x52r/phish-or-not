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
- The redirect resolver connects only to validated, globally routable addresses: each hop is resolved once, every returned address must be public, and the connection is pinned to a validated address so a changing DNS answer cannot redirect it elsewhere. TLS certificate verification still uses the original hostname. Only the default port for the scheme is requested, credential-bearing URLs are never requested, and page content is never downloaded (HEAD only). A chain that cannot be verified to the end is reported as unconfirmed, never as the real destination.
