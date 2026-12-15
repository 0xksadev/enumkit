#!/usr/bin/env bash
# End-to-end enumkit demo against the bundled intentionally misconfigured lab.
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-8899}"
SCOPE_FILE="examples/scope.txt"

python3 lab/target_server.py --port "$PORT" >/dev/null 2>&1 &
LAB_PID=$!
trap 'kill "$LAB_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
  if python3 - "$PORT" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
  then
    break
  fi
  sleep 0.1
done

echo "== http audit =="
python3 -m enumkit http "http://127.0.0.1:${PORT}/" --scope-file "$SCOPE_FILE"

echo
echo "== sensitive paths (sample wordlist) =="
python3 -m enumkit dirs "http://127.0.0.1:${PORT}/" --scope-file "$SCOPE_FILE" --wordlist examples/dirs.txt

echo
echo "== port scan =="
python3 -m enumkit ports 127.0.0.1 --ports "$PORT" --scope-file "$SCOPE_FILE"

echo
echo "== scope guard (must refuse, exit code 2) =="
TMP_SCOPE="$(mktemp)"
printf 'example.com\n' > "$TMP_SCOPE"
set +e
python3 -m enumkit http "http://127.0.0.1:${PORT}/" --scope-file "$TMP_SCOPE"
CODE=$?
set -e
rm -f "$TMP_SCOPE"
echo "exit code: $CODE"
if [ "$CODE" -ne 2 ]; then
  echo "scope guard failed" >&2
  exit 1
fi
