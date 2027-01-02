# Architecture

Notes on how the code is put together, mostly for future me.

## Modules

```
enumkit/
  cli.py          argparse, command handlers, text output
  scope.py        scope file parsing and checks
  report.py       JSON report envelope
  net.py          DNS resolve, TCP connect scan
  subdomains.py   wordlist brute force + crt.sh
  http_tools.py   HTTP requests, fingerprinting, header/cookie audit
  dirscan.py      content discovery
  wordlists.py    built-in ports, subdomain labels, paths
```

`cli.main()` loads the scope file first, then calls the handler for the command. Each handler starts with `scope.require_host()` or `scope.require_url()`. If the target isn't allowed it raises `ScopeError`, which becomes exit code 2.

Handlers return a dict built with `report.envelope()` (`tool`, `version`, `command`, `target`, `generated_at`, `authorized_scope`, `findings`). The text output is just a renderer over the same dict, so text and JSON never disagree.

Only the standard library is used (`socket`, `urllib`, `concurrent.futures`, `ipaddress`, etc).

## Scope matching

| Entry | Matches |
| --- | --- |
| `example.com` | `example.com` and all subdomains |
| `*.example.com` | subdomains only, not `example.com` |
| `203.0.113.10` | that IP |
| `10.0.0.0/24` | any IP in the range |
| `https://host/path` | host is extracted, treated like a domain entry |

Hosts are lowercased, trailing dots and IPv6 brackets are stripped, then IPs are checked against networks before doing suffix matching on names. Hostnames with underscores, spaces or empty labels are rejected.

## HTTP audit flow

```mermaid
sequenceDiagram
    participant U as User
    participant C as cli.py
    participant S as Scope
    participant A as audit_http
    participant T as Target

    U->>C: enumkit http URL --scope-file F
    C->>S: require_url(URL)
    alt out of scope
        S-->>C: ScopeError
        C-->>U: exit 2
    else ok
        C->>A: audit_http(URL, timeout, options)
        A->>T: GET URL
        T-->>A: status, headers, body
        A-->>C: findings
        C-->>U: report
    end
```

## Network behaviour

- Port scan and dir scan use a `ThreadPoolExecutor`, every socket/urllib call has a timeout.
- Bodies are capped (256 KiB for the HTTP audit, 64 KiB for dir scan).
- All HTTP goes through `http_request()`, which takes a `RequestOptions` (extra headers, proxy, TLS verification, delay). The delay is enforced by one shared throttle, so `--delay 0.5` means two requests per second in total, not per thread.
- `dirs` doesn't follow redirects. A custom `HTTPRedirectHandler` returns `None` so 3xx comes back as `HTTPError` and gets reported with its `Location`.
- Banner grab is one `recv` (1s max), with a `HEAD / HTTP/1.0` fallback on common HTTP ports.
- `enumerate_subdomains` takes `resolve_fn` and `passive_fn` so tests don't need DNS.
- Before brute forcing, `detect_wildcard()` resolves two random labels. If they resolve, any brute-force hit that only points at those addresses is dropped. Names from crt.sh are kept either way since they come from real certificates.
- Before `dirs` runs, `calibrate()` requests three random paths. A lot of sites answer unknown paths with 200, 403 or a redirect to a login page. Results with the same status and a similar size (within 100 bytes), or the same redirect target, are filtered out.
- Only allowlisted headers (`REPORTED_HEADERS`) end up in the report. Cookies are parsed for flags and the values are thrown away.

## Adding things

- New header check: add a tuple to `SECURITY_HEADER_CHECKS` in `http_tools.py`.
- New tech fingerprint: add to `TECH_SIGNATURES`. Markers are matched against headers and the first 64 KiB of the body.
- New command: write `_cmd_<name>(args, scope)` in `cli.py`, add it to `HANDLERS` and `RENDERERS`, add the subparser in `build_parser()`. Call `scope.require_*` before doing any network stuff.

## Known issues

- DNS uses the system resolver, which has no timeout. A dead resolver can hang `getaddrinfo`.
- crt.sh is flaky and rate limited, errors show up as a warning.
- Soft-404 filtering is a heuristic. Pages that change a lot between requests (timestamps, CSRF tokens, ads) can still slip through, so check `dirs` results by hand.
