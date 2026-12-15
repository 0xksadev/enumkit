# Proof of Concept walkthrough

Everything in this document runs against the bundled lab target on `127.0.0.1` and requires no network access, no privileges and no external tools. The lab is intentionally misconfigured and contains only placeholder values.

## 1. Setup

Terminal A - start the lab:

```bash
python3 lab/target_server.py --port 8888
# enumkit lab target listening on http://127.0.0.1:8888 (Ctrl+C to stop)
```

Terminal B - confirm the scope file:

```bash
cat examples/scope.txt
# 127.0.0.1
```

The lab exposes deliberate weaknesses:

| Endpoint / behavior | Deliberate weakness |
| --- | --- |
| every response | no CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| every response | `Server: LabServer/0.1` and `X-Powered-By: PHP/7.4.3` version disclosure |
| `/` | `Set-Cookie: session=lab-session-id; Path=/` without `Secure`, `HttpOnly`, `SameSite` |
| `/admin` | exposed admin path returning HTTP 200 |
| `/.env` | exposed config file with placeholder values |
| `/.git/HEAD` | exposed git metadata |
| `/backup.zip` | exposed backup archive |
| `/server-status` | exposed status endpoint |
| `/robots.txt` | discloses the same sensitive paths |

## 2. Scope guard (deny by default)

Before touching the network, confirm that an out-of-scope target is refused:

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file <(echo example.com)
enumkit: target host '127.0.0.1' is not in the authorized scope; add it explicitly to the scope file only if you are authorized to test it
$ echo $?
2
```

## 3. PoC 1 - TCP connect port scan

```bash
$ python3 -m enumkit ports 127.0.0.1 --ports 8888,8000-8002 --scope-file examples/scope.txt --timeout 0.5
enumkit 1.0.0 | ports | 127.0.0.1 (127.0.0.1)
scope: 127.0.0.1
scanned 4 ports, 1 open
  8888/tcp  open  http-alt
```

Only open ports are reported; closed ports drop out silently. `--banner` adds a short banner grab:

```bash
$ python3 -m enumkit ports 127.0.0.1 --ports 8888 --banner --scope-file examples/scope.txt --format json
```

(`banner` shows the first line of the HTTP response, e.g. `HTTP/1.0 200 OK Server: LabServer/0.1`.)

## 4. PoC 2 - HTTP fingerprint and security header audit

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file examples/scope.txt
enumkit 1.0.0 | http | http://127.0.0.1:8888/ (HTTP 200)
scope: 127.0.0.1
title: Acme Internal Wiki
server: LabServer/0.1  | x-powered-by: PHP/7.4.3
technologies: Bootstrap, PHP
findings: 9
  [medium] headers.missing_content_security_policy - Content-Security-Policy is missing
      evidence: Response from http://127.0.0.1:8888/ does not include the Content-Security-Policy header.
      remediation: Define a restrictive Content-Security-Policy (e.g. default-src 'none' or 'self').
  [medium] headers.missing_x_frame_options - X-Frame-Options is missing
      evidence: Response from http://127.0.0.1:8888/ does not include the X-Frame-Options header.
      remediation: Send X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'none'.
  [medium] cookie.missing_secure - Cookie 'session' is missing the Secure attribute
      evidence: Set-Cookie for 'session' has no Secure attribute.
      remediation: Add the Secure attribute so the cookie is only sent over HTTPS.
  [medium] cookie.missing_httponly - Cookie 'session' is missing the HttpOnly attribute
      evidence: Set-Cookie for 'session' has no HttpOnly attribute.
      remediation: Add HttpOnly so client-side scripts cannot read the cookie.
  [low] headers.missing_x_content_type_options - X-Content-Type-Options is missing
  [low] headers.missing_referrer_policy - Referrer-Policy is missing
  [low] cookie.missing_samesite - Cookie 'session' is missing the SameSite attribute
  [info] headers.missing_permissions_policy - Permissions-Policy is missing
  [info] info.version_disclosure - Technology version disclosed in response headers
      evidence: Server: LabServer/0.1 ; X-Powered-By: PHP/7.4.3
      remediation: Remove or minimise version banners (e.g. server_tokens off in nginx).
```

### What each finding means and how to remediate

| Finding | Risk | Fix |
| --- | --- | --- |
| Missing CSP | XSS/data injection impact is not constrained by the browser | Send `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (for HTML apps, tailor sources; avoid `'unsafe-inline'`) |
| Missing X-Frame-Options | Clickjacking | Send `X-Frame-Options: DENY` and/or CSP `frame-ancestors 'none'` |
| Cookie without `Secure` | Cookie can leak over plaintext HTTP | Add `Secure` (serve over HTTPS only) |
| Cookie without `HttpOnly` | XSS can read the session cookie | Add `HttpOnly` |
| Cookie without `SameSite` | Cross-site request contexts send the cookie | Add `SameSite=Lax` or `Strict` |
| Missing `X-Content-Type-Options` | MIME sniffing | Send `X-Content-Type-Options: nosniff` |
| Missing `Referrer-Policy` | URL leakage to third parties | Send `Referrer-Policy: no-referrer` |
| Missing `Permissions-Policy` | Unused browser features remain available | Send `Permissions-Policy: camera=(), microphone=(), geolocation=()` |
| Version disclosure | Aids version-specific exploit selection | Remove version from `Server`/`X-Powered-By` |

A hardened response (all headers present and valid, cookie flags set, no version banner) produces **zero findings** - see `tests/test_http_audit.py::test_hardened_target_has_no_findings`.

## 5. PoC 3 - sensitive path discovery

```bash
$ python3 -m enumkit dirs http://127.0.0.1:8888/ --scope-file examples/scope.txt --wordlist examples/dirs.txt
enumkit 1.0.0 | dirs | http://127.0.0.1:8888/
scope: 127.0.0.1
probed 8 words, 6 paths found
  200  /.env                             112 bytes
  200  /.git/HEAD                         21 bytes
  200  /admin                            139 bytes
  200  /backup.zip                        26 bytes
  200  /robots.txt                        94 bytes
  200  /server-status                    133 bytes
```

Requesting `/.env` returns placeholder content only:

```bash
$ curl -s http://127.0.0.1:8888/.env
APP_ENV=local
APP_DEBUG=true
DB_PASSWORD=lab-only-not-a-real-secret
EXTERNAL_API_KEY=lab-only-placeholder-value
```

Remediation: block dotfiles and backup archives at the web server/reverse proxy, move secrets to a secret manager, delete build artifacts from the web root, and restrict status endpoints to localhost. `/robots.txt` should not be used as an access-control mechanism.

Extensions can be appended to words without an extension:

```bash
$ python3 -m enumkit dirs http://127.0.0.1:8888/ --scope-file examples/scope.txt --extensions .php --format json
```

## 6. PoC 4 - subdomain discovery logic (offline)

Active DNS brute force needs names that are actually in DNS, so the merge/filter logic is demonstrated offline with an injected resolver:

```bash
$ python3 - <<'PY'
from enumkit.subdomains import enumerate_subdomains

fake_dns = {"www.lab.test": ["127.0.0.1"], "api.lab.test": ["127.0.0.1"]}
results = enumerate_subdomains(
    "lab.test",
    ["www", "api", "dev"],
    resolve_fn=lambda name: fake_dns.get(name, []),
    passive_fn=lambda domain: ["*.cdn.lab.test", "evil.example.net"],
)
for item in results:
    print(item)
PY
{'subdomain': 'api.lab.test', 'addresses': ['127.0.0.1']}
{'subdomain': 'cdn.lab.test', 'addresses': []}
{'subdomain': 'www.lab.test', 'addresses': ['127.0.0.1']}
```

`dev.lab.test` did not resolve and is omitted; `cdn.lab.test` came from the passive source and is reported unresolved; `evil.example.net` is dropped because it is not under `lab.test`.

For a real engagement against a domain in your scope file:

```bash
python3 -m enumkit subdomains your-scope.example --wordlist examples/subdomains.txt --passive --scope-file scope.txt
```

## 7. End-to-end script

`scripts/poc.sh` starts the lab on a free port, waits for it, runs ports/http/dirs, and cleans up:

```bash
bash scripts/poc.sh
```

## 8. Troubleshooting

- **`Address already in use`** - the lab port is busy; pick another with `python3 lab/target_server.py --port 8899` and add `--scope-file` entry `127.0.0.1` (still matches any port).
- **`could not resolve host`** - `ports` resolves via the system resolver; with `127.0.0.1` this happens only if the OS resolver is broken.
- **crt.sh warning** - public CT log service unavailable or rate-limited; active brute force results are still returned.
