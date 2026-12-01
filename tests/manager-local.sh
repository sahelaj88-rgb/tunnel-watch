#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export LAB="$tmp" APP="$PWD/target/release/tunnel-watch"
mkdir "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/ssh" <<'STUB'
#!/usr/bin/env bash
set -eu
while [[ "$1" == -* ]]; do shift; done
export TUNNEL_WATCH_DIR="$LAB/$1"
shift 2
exec "$APP" "$@"
STUB
cat > "$tmp/bin/dig" <<'STUB'
#!/bin/sh
echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'
echo 'example.com. 60 IN A 192.0.2.10'
echo ';; Query time: 12 msec'
STUB
chmod +x "$tmp/bin/"*
menu() { printf '%s\n' "${@:2}" | TUNNEL_WATCH_DIR="$tmp/$1" "$APP"; }
menu 192.0.2.3 3 1 192.0.2.53 0
menu 192.0.2.4 4 0
menu 192.0.2.2 2 1 192.0.2.4 0
menu 192.0.2.1 1 1 192.0.2.3 3 192.0.2.2 4 192.0.2.3 192.0.2.4 0
printf '192.0.2.53\n192.0.2.54\n' > "$tmp/192.0.2.1/dns.txt"
menu 192.0.2.1 6 5 0 > "$tmp/status"
grep -Fq '192.0.2.3 -> 192.0.2.4' "$tmp/status"
report="$tmp/192.0.2.1/tunnel_report.html"
grep -Fq 'SSH peer 192.0.2.4: verified' "$report"
grep -Fq '192.0.2.53: A answer received' "$report"
grep -Fq '192.0.2.54: skipped' "$report"
