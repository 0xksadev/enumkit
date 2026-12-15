# Architecture

enumkit is deliberately small and dependency-free so it can be read end-to-end in one sitting and dropped onto any host with Python 3.10+.

## Module map

```mermaid
flowchart TD
    CLI["cli.py<br/>argparse commands + text renderers"]
    SCOPE["scope.py<br/>deny-by-default allowlist"]
    REPORT["report.py<br/>JSON envelope + emit"]
    DNS["net.resolve_host"]
    PORTS["net.scan_ports / parse_ports"]
    SUB["subdomains.py<br/>brute force + crt.sh"]
    HTTP["http_tools.audit_http"]
    REQ["http_tools.http_request"]
    DIRS["dirscan.probe_paths"]
    WL["wordlists.py<br/>built-in ports/labels/paths"]
    LAB["lab/target_server.py<br/>intentionally misconfigured target"]

    CLI --> SCOPE
    CLI --> DNS
    CLI --> PORTS
    CLI --> SUB
    CLI --> HTTP
    CLI --> DIRS
    CLI --> REPORT
    SUB --> DNS
    HTTP --> REQ
    DIRS --> REQ
    PORTS --> WL
    SUB --> WL
    DIRS --> WL
    LAB -. "PoC / demo traffic" .-> REQ
```

## Design principles

1. **Authorization is a precondition, not a flag.**
   `cli.main()` loads `Scope.from_file()` before dispatching any handler. Each handler calls `scope.require_host()` or `scope.require_url()` as its first action. A target outside the allowlist raises `ScopeError`, which maps to exit code `2` and an empty stdout report. There is no override switch.

2. **Every command returns the same report envelope.**
   Handlers produce plain dictionaries via `report.envelope()`: `tool`, `version`, `command`, `target`, `generated_at`, `authorized_scope`, `findings`. Text renderers only format this dictionary, so `--format text` and `--format json` always agree.

3. **Bounded network activity.**
   - Concurrency uses `ThreadPoolExecutor` with `workers` clamped to the number of tasks.
   - Every socket and urllib call receives a timeout (`--timeout`).
   - Response bodies are capped at `MAX_BODY` (256 KiB for audits, 4 KiB for content discovery).
   - Content discovery sends exactly one GET per candidate, does not follow redirects and does not mutate state.

4. **No secret material in reports.**
   HTTP auditing stores only allowlisted response headers (`REPORTED_HEADERS`) and cookie flags; `Set-Cookie` values are parsed and discarded. Findings contain evidence strings built from header names/flags, never cookie values.

5. **Standard library only.**
   Modules used: `argparse`, `concurrent.futures`, `socket`, `urllib.request`, `urllib.parse`, `urllib.error`, `ipaddress`, `re`, `json`, `datetime`, `pathlib`. This keeps install friction at zero and makes every failure mode auditable.

## Scope semantics

`Scope` compiles scope-file entries into three sets:

| Entry form | Stored as | Matches |
| --- | --- | --- |
| `example.com` | `_domains` | `example.com` and any `*.example.com` |
| `*.example.com` | `_wildcards` | only strict subdomains of `example.com` |
| `203.0.113.10` | `_networks` (`/32` or `/128`) | that single address |
| `10.0.0.0/24` | `_networks` | any address inside the CIDR |
| `https://host/path` | `_domains` (host extracted) | host and its subdomains |

`allows_host()` strips whitespace, lowercases, removes a trailing dot and brackets around IPv6 literals, then checks IP membership before hostname suffix matching. Invalid hostnames (underscores, spaces, empty labels) are rejected.

## Request flow (HTTP audit)

```mermaid
sequenceDiagram
    participant U as User
    participant C as cli.py
    participant S as Scope
    participant A as http_tools.audit_http
    participant T as Target

    U->>C: enumkit http URL --scope-file F
    C->>S: Scope.from_file(F)
    C->>S: require_url(URL)
    alt out of scope
        S-->>C: ScopeError
        C-->>U: stderr message, exit 2
    else in scope
        S-->>C: ok
        C->>A: audit_http(URL, timeout)
        A->>T: GET URL (UA: enumkit/1.0)
        T-->>A: status, headers, body (capped)
        A->>A: header checks, cookie flag checks, tech signatures, title
        A-->>C: result dict
        C->>C: sort findings by severity
        C-->>U: envelope (text or JSON)
    end
```

## Concurrency and timeouts

- `net.scan_ports` fans out one `socket.create_connection(..., timeout=timeout)` per port and collects open ports in port order.
- `dirscan.probe_paths` fans out one `http_request` per candidate path; redirects are disabled by a custom `HTTPRedirectHandler` that returns `None`, causing `urllib` to surface `3xx` as `HTTPError` which is captured as data (with the `Location` header).
- `subdomains.enumerate_subdomains` resolves active candidates concurrently; `resolve_fn` and `passive_fn` are injectable so tests run offline.
- Banner grabbing is a single `recv` (max 1 s) and falls back to one `HEAD / HTTP/1.0` request on common HTTP ports only.

## Extension guide

**Add a security header check** - append a tuple to `SECURITY_HEADER_CHECKS` in `http_tools.py` and add the header to `REPORTED_HEADERS` if it should appear in the report's `headers` block. No CLI changes are required.

**Add a technology signature** - append `(name, (marker, ...))` to `TECH_SIGNATURES`. Markers are matched lowercase against response headers plus the first 64 KiB of the body.

**Add a built-in wordlist entry** - edit `wordlists.py` or pass `--wordlist` at runtime.

**Add a subcommand** - create a handler `_cmd_<name>(args, scope) -> dict` in `cli.py`, register it in `HANDLERS` and `RENDERERS`, and wire the subparser in `build_parser()`. The handler must call `scope.require_*` before any network access.

## Known limitations

- DNS resolution uses the system resolver without a configurable timeout; `getaddrinfo` can block on a dead resolver.
- Passive crt.sh lookup is best-effort and rate-limited by the public service; failures are reported as `warning`.
- Content discovery does not calibrate against soft-404 pages, so catch-all responses may appear as findings. Verify hits manually.
- HTTP fingerprinting is signature-based and intentionally conservative; it reports what it can prove from headers/body markers rather than guessing.
