# enumkit

Small enumeration toolkit for pentests and bug bounty recon. Written with the Python standard library only, so there is nothing to install. Needs Python 3.10+.

Every command requires a `--scope-file`. If the target isn't in it, enumkit exits with code 2 before sending anything. Only use it on things you're authorized to test.

## Commands

```
resolve HOST          DNS A/AAAA lookup
subdomains DOMAIN     wordlist brute force, optional crt.sh lookup
ports HOST            TCP connect scan with optional banner grab
http URL              fingerprint + security header/cookie check
dirs URL              simple content discovery
```

All commands support `--format json` and `-o FILE`. Full reference in [docs/COMMANDS.md](docs/COMMANDS.md).

## Usage

Put the targets you're allowed to test in a scope file:

```text
# scope.txt
example.com
203.0.113.10
```

Then run whatever you need:

```bash
python3 -m enumkit subdomains example.com --passive --scope-file scope.txt
python3 -m enumkit ports app.example.com --banner --scope-file scope.txt
python3 -m enumkit http https://app.example.com/ --scope-file scope.txt
python3 -m enumkit dirs https://app.example.com/ --extensions .php,.bak --scope-file scope.txt
```

For bug bounty programs you usually want to identify yourself, keep the rate low and see the traffic in Burp:

```bash
python3 -m enumkit dirs https://app.example.com/ --scope-file scope.txt \
  -H "X-Bug-Bounty: yourhandle" --delay 0.5 --threads 4 \
  --proxy http://127.0.0.1:8080 --no-verify-tls
```

| Option | Commands | What it does |
| --- | --- | --- |
| `-H 'Name: value'` | http, dirs | extra header, can be repeated |
| `--user-agent` | http, dirs | replace the default browser UA |
| `--proxy URL` | http, dirs | send traffic through Burp/ZAP |
| `--delay N` | http, dirs | at least N seconds between requests (shared by all threads) |
| `--no-verify-tls` | http, dirs | skip cert checks (self-signed certs, or when proxying through Burp) |
| `--exclude-status` | dirs | status codes to hide, default `404` |
| `--no-calibrate` | dirs | turn off soft-404 filtering |
| `--no-wildcard-check` | subdomains | keep hits even when the domain has wildcard DNS |

Real sites often answer every unknown path with 200 or a redirect to the login page, and some domains resolve any subdomain. `dirs` and `subdomains` check for this first and drop results that look like the fake answer.

Example output:

```text
enumkit 1.1.0 | dirs | https://0xksadev.github.io/
scope: 0xksadev.github.io
probed 7 words, 5 paths found
  301  /about                            162 bytes  -> https://0xksadev.github.io/about/
  301  /blog                             162 bytes  -> https://0xksadev.github.io/blog/
  200  /feed.xml                       65536 bytes
  301  /posts                            162 bytes  -> https://0xksadev.github.io/posts/
  200  /robots.txt                        72 bytes
```

Out of scope target:

```bash
$ python3 -m enumkit http https://example.org/ --scope-file scope.txt
enumkit: target host 'example.org' is not in the authorized scope; add it explicitly to the scope file only if you are authorized to test it
$ echo $?
2
```

## Scope file

One entry per line, `#` for comments:

```text
example.com            # domain + subdomains
*.staging.example.com  # subdomains only
203.0.113.10
10.10.0.0/24
https://app.example.com/
```

Empty scope files are rejected and there is no flag to skip the check.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

Tests spin up local servers on random ports, so they work offline.

## Known limitations

- Connect scan only, no SYN scan or OS detection.
- Soft-404 filtering is a heuristic. Pages that change on every request can still slip through, so double check `dirs` results.
- `ports` and `subdomains` don't use `--proxy` (raw TCP and DNS).
- crt.sh lookups fail sometimes; enumkit just prints a warning.

More details: [architecture](docs/ARCHITECTURE.md), [security policy](SECURITY.md).

## License

MIT
