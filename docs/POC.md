# PoC

Walkthrough against the lab server. Everything runs on 127.0.0.1, no internet needed.

## Setup

```bash
python3 lab/target_server.py --port 8888
```

`examples/scope.txt` just contains `127.0.0.1`.

The lab is broken on purpose:

- no security headers at all
- `Server: LabServer/0.1` and `X-Powered-By: PHP/7.4.3`
- `session` cookie without Secure/HttpOnly/SameSite
- `/admin`, `/.env`, `/.git/HEAD`, `/backup.zip`, `/server-status` all return 200
- `/robots.txt` lists those same paths

## Scope check

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file <(echo example.com)
enumkit: target host '127.0.0.1' is not in the authorized scope; add it explicitly to the scope file only if you are authorized to test it
$ echo $?
2
```

## Port scan

```bash
$ python3 -m enumkit ports 127.0.0.1 --ports 8888,8000-8002 --scope-file examples/scope.txt --timeout 0.5
enumkit 1.0.0 | ports | 127.0.0.1 (127.0.0.1)
scope: 127.0.0.1
scanned 4 ports, 1 open
  8888/tcp  open  http-alt
```

Add `--banner` to grab the first line of the response (`HTTP/1.0 200 OK Server: LabServer/0.1`).

## HTTP audit

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file examples/scope.txt
enumkit 1.0.0 | http | http://127.0.0.1:8888/ (HTTP 200)
scope: 127.0.0.1
title: Acme Internal Wiki
server: LabServer/0.1  | x-powered-by: PHP/7.4.3
technologies: Bootstrap, PHP
findings: 9
  [medium] headers.missing_content_security_policy - Content-Security-Policy is missing
  [medium] headers.missing_x_frame_options - X-Frame-Options is missing
  [medium] cookie.missing_secure - Cookie 'session' is missing the Secure attribute
  [medium] cookie.missing_httponly - Cookie 'session' is missing the HttpOnly attribute
  [low] headers.missing_x_content_type_options - X-Content-Type-Options is missing
  [low] headers.missing_referrer_policy - Referrer-Policy is missing
  [low] cookie.missing_samesite - Cookie 'session' is missing the SameSite attribute
  [info] headers.missing_permissions_policy - Permissions-Policy is missing
  [info] info.version_disclosure - Technology version disclosed in response headers
```

(evidence and remediation lines trimmed)

Fixes:

| Finding | Fix |
| --- | --- |
| no CSP | `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` or something tailored to the app |
| no X-Frame-Options | `X-Frame-Options: DENY` |
| cookie flags | add `Secure; HttpOnly; SameSite=Lax` |
| no X-Content-Type-Options | `nosniff` |
| no Referrer-Policy | `no-referrer` |
| no Permissions-Policy | `camera=(), microphone=(), geolocation=()` |
| version banners | strip versions from `Server` / `X-Powered-By` |

With all of that fixed the audit returns zero findings, see `test_hardened_target_has_no_findings` in `tests/test_http_audit.py`.

## Dir scan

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

```bash
$ curl -s http://127.0.0.1:8888/.env
APP_ENV=local
APP_DEBUG=true
DB_PASSWORD=lab-only-not-a-real-secret
EXTERNAL_API_KEY=lab-only-placeholder-value
```

The usual fix: block dotfiles and archives at the web server, keep secrets out of the web root, restrict status pages to localhost. robots.txt is not access control.

`--extensions .php` appends extensions to words that don't have one.

## Subdomains (offline)

Brute force needs real DNS, so this uses a fake resolver to show how results are merged:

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

`dev` doesn't resolve so it's dropped. `cdn` came from the passive source and shows up unresolved. `evil.example.net` isn't under `lab.test` so it's filtered out.

Real usage:

```bash
python3 -m enumkit subdomains your-scope.example --wordlist examples/subdomains.txt --passive --scope-file scope.txt
```

## Script

`bash scripts/poc.sh` starts the lab on a free port, runs ports/http/dirs and stops it.

## Troubleshooting

- `Address already in use`: run the lab on another port, `127.0.0.1` in the scope file matches any port.
- crt.sh warning: the service is down or rate limiting you, brute force results still come back.
