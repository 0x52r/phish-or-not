# Security Policy

## Supported versions and network access

The Python package declares version 0.3.1. The web release is v0.4. The support policy below covers the Python package. Web support is listed separately.

| Distribution | Version | Support |
|---|---|---|
| Python package | 0.3.x | Supported |
| Python package | Earlier than 0.3 | Best effort |
| Web app | 0.4 | No defined support commitment |

Use `--offline` to disable both redirect resolution and domain-age lookups in the CLI. The `--no-resolve` and `--no-age` flags each disable only one type of lookup. The web app is not an offline mode.

## Reporting a vulnerability

This is an educational heuristic tool. It does not store or transmit user data beyond the network requests it makes (redirect resolution and optional RDAP lookups).

If you find a security issue in the tool itself (for example SSRF in the redirect follower, or unexpected behavior that could be abused):

1. **Do not** open a public issue with exploit details.
2. Open a private security advisory on GitHub, or contact the maintainer via the profile.

We will acknowledge reports and aim to fix confirmed issues promptly.

## Scope notes

- The redirect resolver connects only to validated, globally routable addresses: each hop is resolved once, every returned address must be public, and the connection is pinned to a validated address so a changing DNS answer cannot redirect it elsewhere. TLS certificate verification still uses the original hostname. Only the default port for the scheme is requested, credential-bearing URLs are never requested, and page content is never downloaded (HEAD only). A chain that cannot be verified to the end is reported as unconfirmed, never as the real destination.
- The web API (`POST /api/analyze`) is rate limited at the platform edge: a Vercel WAF rule allows 30 requests per 600 seconds per client IP (fixed window) and answers excess requests with 429 before the function runs. Counters are tracked per region, so the budget is shared across function instances within a region, not globally. An in-function sliding-window limiter with the same budget remains as defense in depth for environments the edge rule does not cover; its state is in-memory, expiring and bounded. Client identity is taken from forwarding headers the platform sets or overwrites at its edge and is validated as an IP address before use. Submitted URLs are never stored or logged by the limiter. The edge rule lives in the hosting project's firewall configuration (it cannot be expressed in `vercel.json`); recreate it with:

  ```bash
  vercel firewall rules add "Rate limit analyze API" \
    --condition '{"type":"path","op":"eq","value":"/api/analyze"}' \
    --condition '{"type":"method","op":"eq","value":"POST"}' \
    --action rate_limit \
    --rate-limit-window 600 \
    --rate-limit-requests 30 \
    --rate-limit-action rate_limit \
    --yes
  vercel firewall publish
  ```
