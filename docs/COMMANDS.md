# Command reference

All commands share these options:

| Option | Description |
| --- | --- |
| `--scope-file PATH` | Required. Allowlist file. Targets outside it are refused before any network request. |
| `--format text\|json` | Output format (default `text`). |
| `-o, --output PATH` | Write the report to a file instead of stdout. |
| `--threads N` | Worker threads for concurrent operations (default `32`). |
| `--timeout SECONDS` | Per-operation network timeout (default `5.0`). |

`http` and `dirs` also take:

| Option | Description |
| --- | --- |
| `-H, --header 'Name: value'` | Extra request header, repeatable. |
| `--user-agent UA` | Replace the default browser User-Agent. |
| `--proxy URL` | Send traffic through an HTTP proxy such as Burp (`http://127.0.0.1:8080`). |
| `--delay SECONDS` | Minimum gap between requests, shared across threads. |
| `--no-verify-tls` | Don't verify TLS certificates. Needed when proxying HTTPS through Burp. |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Command completed (findings, including high severity, are still exit code `0`). |
| `2` | Usage error, invalid scope file, out-of-scope target, or network failure. |

## `resolve HOST`

Resolve A/AAAA records using the system resolver.

```bash
python3 -m enumkit resolve www.example.com --scope-file scope.txt
```

Findings array item:

```json
{"host": "www.example.com", "addresses": ["93.184.216.34"], "resolved": true}
```

## `subdomains DOMAIN`

Discover subdomains for `DOMAIN`. The apex must be in scope.

| Option | Description |
| --- | --- |
| `--wordlist PATH` | Custom wordlist of labels (one per line, `#` comments). Defaults to a built-in list of ~67 common labels. |
| `--passive` | Also query crt.sh certificate transparency logs and merge discovered names. |
| `--no-bruteforce` | Skip DNS brute force (useful together with `--passive`). |
| `--no-wildcard-check` | Keep brute-force hits even if the domain has wildcard DNS. |

```bash
python3 -m enumkit subdomains example.com --wordlist examples/subdomains.txt --scope-file scope.txt
python3 -m enumkit subdomains example.com --passive --no-bruteforce --scope-file scope.txt --format json
```

Findings array items:

```json
{"subdomain": "www.example.com", "addresses": ["203.0.113.10"]}
```

Active candidates are reported only when they resolve. Passive names are merged and resolved best-effort; an empty `addresses` list means the name appeared in CT logs but did not resolve at scan time. If crt.sh is unreachable, the report contains a `warning` field and the command continues.

Before brute forcing, two random labels are resolved. If they resolve (wildcard DNS), brute-force hits that only point at the same addresses are dropped and the report gets `wildcard_addresses` plus a `warning`.

## `ports HOST`

TCP connect scan against `HOST` (the host must be in scope; the first resolved address is scanned).

| Option | Description |
| --- | --- |
| `--ports SPEC` | `top` (default, 44 common ports), comma list `80,443`, ranges `8000-8010`, or mixed. |
| `--banner` | Attempt a short, non-intrusive banner grab (a single `HEAD` request for HTTP ports, otherwise one `recv`). |

```bash
python3 -m enumkit ports 203.0.113.10 --ports 80,443,8000-8010 --scope-file scope.txt
python3 -m enumkit ports app.example.com --banner --scope-file scope.txt --format json
```

Findings array items:

```json
{"port": 8080, "service": "http-alt", "state": "open", "banner": "HTTP/1.0 200 OK Server: ..."}
```

Only open ports are included.

## `http URL`

Follows redirects (up to the urllib default) and performs a passive audit: fingerprinting plus security header and cookie checks.

Checks performed:

| Finding ID | Severity | What is checked |
| --- | --- | --- |
| `headers.missing_content_security_policy` | medium | `Content-Security-Policy` present |
| `headers.missing_strict_transport_security` | medium | `Strict-Transport-Security` present (HTTPS targets only) |
| `headers.weak_hsts_max_age` | low | HSTS `max-age >= 15552000` |
| `headers.missing_x_frame_options` | medium | `X-Frame-Options` present |
| `headers.weak_x_frame_options` | low | Value is `DENY` or `SAMEORIGIN` |
| `headers.missing_x_content_type_options` | low | Header present |
| `headers.weak_x_content_type_options` | low | Value is `nosniff` |
| `headers.missing_referrer_policy` | low | Header present |
| `headers.missing_permissions_policy` | info | Header present |
| `headers.csp_unsafe_inline` | low | CSP does not contain `'unsafe-inline'` |
| `cookie.missing_secure` | medium | Per cookie: `Secure` attribute |
| `cookie.missing_httponly` | medium | Per cookie: `HttpOnly` attribute |
| `cookie.missing_samesite` | low | Per cookie: `SameSite` attribute |
| `info.version_disclosure` | info | Digits in `Server` / `X-Powered-By` |

Cookie values are never copied into findings or reports.

```bash
python3 -m enumkit http https://app.example.com/ --scope-file scope.txt -H "X-Bug-Bounty: yourhandle"
python3 -m enumkit http https://app.example.com/ --scope-file scope.txt --format json -o http.json
```

The report adds these top-level fields: `url`, `status`, `title`, `server`, `powered_by`, `technologies`, `headers` (allowlisted response headers), `cookies` (name and flag booleans only).

## `dirs URL`

Probe candidate paths with one GET per candidate. Redirects are not followed so `3xx` responses and their `Location` header are reported. Status `404`, any `5xx`, and connection errors are excluded.

| Option | Description |
| --- | --- |
| `--wordlist PATH` | Path wordlist (defaults to a built-in list of 50 paths). |
| `--extensions LIST` | Comma-separated suffixes appended to words without an extension, e.g. `.php,.bak`. |
| `--exclude-status LIST` | Status codes to hide (default `404`). |
| `--no-calibrate` | Skip soft-404 detection. |

Before scanning, `dirs` requests three random paths. If the site answers them with something other than 404 (a 200 error page, a 403, a redirect to login), results with the same status and similar size, or the same redirect target, are filtered. The baselines are in the report as `calibration`.

```bash
python3 -m enumkit dirs https://app.example.com/ --wordlist examples/dirs.txt --scope-file scope.txt
python3 -m enumkit dirs https://app.example.com/ --extensions .php,.bak --delay 0.5 --scope-file scope.txt --format json
```

Findings array items:

```json
{"path": "/admin", "url": "https://app.example.com/admin", "status": 200, "size": 139, "location": ""}
```

## JSON report envelope

Every `--format json` report has this shape:

```json
{
  "tool": "enumkit",
  "version": "1.1.0",
  "command": "http",
  "target": "https://app.example.com/",
  "generated_at": "2026-12-15T08:00:00+00:00",
  "authorized_scope": ["example.com"],
  "findings": [],
  "...command-specific fields (e.g. scanned_ports, technologies, warning)"
}
```

`authorized_scope` echoes the scope-file entries so a report is self-describing during review.
