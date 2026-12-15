# enumkit

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)
![Tests](https://img.shields.io/badge/tests-32%20passing-brightgreen)

A lightweight, **scope-aware enumeration toolkit** for authorized security assessments. Built with the Python standard library only - no virtualenv, no dependencies, no setup.

> **Authorized use only.** Every command requires an explicit allowlist file (`--scope-file`) and refuses to contact any target that is not listed. Use enumkit only on systems you own or have written permission to test.

## Why enumkit

- **Scope-first by design** - deny-by-default allowlist for domains, wildcards, IPs and CIDRs; targets outside scope exit with code `2` before a single packet is sent.
- **Zero dependencies** - pure Python 3.10+ standard library.
- **Bounded and predictable** - thread-pool concurrency, per-operation timeouts, capped response bodies, no exploitation payloads.
- **Machine-readable output** - every command supports `--format json` and `-o`, producing one consistent report envelope.
- **Runnable lab included** - an intentionally misconfigured local HTTP target (`lab/target_server.py`) plus a scripted PoC walkthrough.

## Commands

| Command | What it does |
| --- | --- |
| `resolve HOST` | Resolve DNS A/AAAA records |
| `subdomains DOMAIN` | Subdomain discovery via wordlist DNS brute force and optional crt.sh passive lookup |
| `ports HOST` | TCP connect scan with optional short banner grab |
| `http URL` | HTTP fingerprinting + security header and cookie audit |
| `dirs URL` | Bounded web content discovery with optional extensions |

## Quick start

```bash
# 1. Start the intentionally misconfigured lab target (127.0.0.1 only)
python3 lab/target_server.py --port 8888

# 2. In another terminal, audit it
python3 -m enumkit http http://127.0.0.1:8888/ --scope-file examples/scope.txt
python3 -m enumkit ports 127.0.0.1 --ports 8888 --scope-file examples/scope.txt
python3 -m enumkit dirs http://127.0.0.1:8888/ --scope-file examples/scope.txt --wordlist examples/dirs.txt
```

Or run the whole scripted demo at once:

```bash
bash scripts/poc.sh
```

### Sample output (`http` audit against the lab)

```text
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
  ...
```

### Sample output (`dirs` against the lab)

```text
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

### Scope guard in action

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file <(echo example.com)
enumkit: target host '127.0.0.1' is not in the authorized scope; add it explicitly to the scope file only if you are authorized to test it
$ echo $?
2
```

## Scope file format

One entry per line, `#` starts a comment:

```text
# authorized targets for this engagement
example.com            # the domain and all of its subdomains
*.staging.example.com  # only subdomains, not the apex
203.0.113.10           # a single IP
10.10.0.0/24           # a CIDR range
https://app.example.com/ # hostname extracted from a URL
```

An empty or unreadable scope file is rejected. There is no `--insecure` or bypass flag.

## Project layout

```text
enumkit/
├── enumkit/
│   ├── cli.py          # argparse CLI and text renderers
│   ├── scope.py        # deny-by-default allowlist enforcement
│   ├── net.py          # DNS resolution + TCP connect port scan
│   ├── subdomains.py   # wordlist brute force + crt.sh passive lookup
│   ├── http_tools.py   # HTTP request helper, fingerprinting, header/cookie audit
│   ├── dirscan.py      # bounded content discovery
│   ├── wordlists.py    # built-in ports / subdomains / paths
│   └── report.py       # JSON report envelope
├── lab/target_server.py  # intentionally misconfigured local target
├── examples/           # sample scope file and wordlists
├── scripts/poc.sh      # end-to-end demo script
├── ci/ci.yml           # GitHub Actions workflow template (copy to .github/workflows/ci.yml)
├── tests/              # 32 unittest cases (no external test deps)
└── docs/
    ├── COMMANDS.md     # full CLI reference and JSON schema
    ├── ARCHITECTURE.md # design, data flow, extension guide
    └── POC.md          # step-by-step proof of concept against the lab
```

## Testing

```bash
python3 -m unittest discover -s tests -t . -v
```

The suite starts real local HTTP servers and sockets on ephemeral ports, so it runs offline and needs no privileges.

## Documentation

- [Command reference](docs/COMMANDS.md)
- [Architecture & design](docs/ARCHITECTURE.md)
- [Proof of concept walkthrough](docs/POC.md)
- [Security & responsible use](SECURITY.md)

## Limitations

- TCP **connect** scan only - no SYN scanning, OS detection or service exploitation.
- Content discovery is a simple wordlist probe; it does not attempt soft-404 calibration. Verify results manually.
- Passive subdomain lookup depends on the public crt.sh service and handles its failures as a warning.
- HTTP audit is passive: one GET request, no payload injection. The bundled lab exists so findings and remediations can be reproduced safely.

## License

MIT - see [LICENSE](LICENSE).
