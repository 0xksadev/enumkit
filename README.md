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

There's a deliberately misconfigured test server in `lab/` you can point it at:

```bash
python3 lab/target_server.py --port 8888

# in another terminal
python3 -m enumkit http http://127.0.0.1:8888/ --scope-file examples/scope.txt
python3 -m enumkit ports 127.0.0.1 --ports 8888 --scope-file examples/scope.txt
python3 -m enumkit dirs http://127.0.0.1:8888/ --scope-file examples/scope.txt --wordlist examples/dirs.txt
```

`bash scripts/poc.sh` runs the whole thing end to end.

Example output:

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

Out of scope target:

```bash
$ python3 -m enumkit http http://127.0.0.1:8888/ --scope-file <(echo example.com)
enumkit: target host '127.0.0.1' is not in the authorized scope; add it explicitly to the scope file only if you are authorized to test it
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
- `dirs` doesn't do soft-404 detection, double check the results.
- crt.sh lookups fail sometimes; enumkit just prints a warning.

More details: [architecture](docs/ARCHITECTURE.md), [PoC walkthrough](docs/POC.md), [security policy](SECURITY.md).

## License

MIT
