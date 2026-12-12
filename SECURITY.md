# Security policy

## A vulnerability in aegis-bench

If you find a security problem in aegis-bench itself (the runner, the lab, the action or the release process), please report it privately through GitHub: <https://github.com/SoniAnirudh/aegis-bench/security/advisories/new>.

Please do not open a public issue for it. Give the version, the steps to reproduce, and what an attacker could do.

## A finding about a gateway

If a benchmark run shows a problem in a gateway, that is not a vulnerability in aegis-bench. Follow [docs/publishing-results.md](docs/publishing-results.md): tell the vendor's security contact first and wait before you post.

## Using the lab safely

The lab identity provider mints any token on request, and every key in the lab is a test-only value. Never let a production gateway trust the lab. See the Warnings in the [README](README.md#warnings).
