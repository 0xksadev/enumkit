# Security & responsible use

## Authorized use only

enumkit is a security testing tool provided for **authorized security assessments, lab practice and education**. You must only run it against systems you own or for which you have explicit, documented permission from the owner. Testing systems without authorization is illegal in many jurisdictions and violates this project's intended use.

## Built-in guardrails

- **Deny-by-default scope allowlist** - every target command requires `--scope-file`; targets that do not match are refused with exit code `2` before any network request is made. There is intentionally no bypass flag.
- **No exploitation** - enumkit performs DNS resolution, TCP connect checks, single GET/HEAD requests and one-recv banner grabs. It does not send injection payloads, brute-force credentials, or modify remote state.
- **Bounded activity** - thread counts are clamped, requests carry timeouts, and response bodies are size-capped.
- **No secret capture** - cookie values are parsed for flags and never written to reports; response headers are filtered through an allowlist.

## What enumkit does not do

- No SYN scanning, OS fingerprinting, service exploitation or fuzzing.
- No credential attacks or authentication bypass attempts.
- No automatic scope discovery - you must explicitly list every target.

## Lab target warning

`lab/target_server.py` is an intentionally vulnerable, fake application that binds to `127.0.0.1` and contains only placeholder values. Do not deploy it to a public interface.

## Reporting a security issue in enumkit

If you find a vulnerability in enumkit itself (for example a scope-guard bypass), please report it privately through GitHub Security Advisories on the repository (`Security` -> `Report a vulnerability`) rather than opening a public issue.
