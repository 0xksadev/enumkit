# Security

## Use

Only run enumkit against systems you own or have written permission to test.

A few things are built in to make accidents less likely:

- Every command needs `--scope-file`. Targets not in the file are refused (exit code 2) before any request is sent. There's no flag to turn this off.
- It only does DNS lookups, TCP connects, single GET/HEAD requests and a short banner read. No payloads, no credential brute forcing.
- Threads, timeouts and response sizes are capped.
- Cookie values are never written to reports.

`lab/target_server.py` is intentionally vulnerable and only binds to 127.0.0.1. Don't expose it.

## Reporting issues

If you find a bug in enumkit itself (for example a way around the scope check), please report it privately via GitHub Security Advisories (Security -> Report a vulnerability) instead of opening a public issue.
