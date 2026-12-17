#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="${BEE_DECODE_VENV:-$ROOT_DIR/.venv}"
private_dir="$ROOT_DIR/Tools/private"
ca_dir="$ROOT_DIR/Tools/mitmproxy-ca"
token_file="$private_dir/session-token.txt"

if [[ ! -x "$VENV_DIR/bin/mitmdump" ]]; then
  echo "Missing mitmproxy. Run: python3 -m venv .venv && .venv/bin/pip install -r Tools/requirements.txt"
  exit 1
fi
if lsof -nP -iTCP:8080 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port 8080 is already in use. Stop that listener before starting this capture."
  exit 1
fi
if [[ -s "$token_file" ]]; then
  echo "A session token already exists in $token_file. Move or remove it before recapturing."
  exit 1
fi

interface="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
if [[ -z "$interface" || "$interface" == utun* ]]; then
  interface="en0"
fi
address="$(ipconfig getifaddr "$interface" 2>/dev/null || ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en5 2>/dev/null || true)"
if [[ -z "$address" ]]; then
  echo "Could not determine this Mac's LAN address. Check Wi-Fi and try again."
  exit 1
fi
subnet_mask="$(ipconfig getoption "$interface" subnet_mask 2>/dev/null || echo "255.255.255.0")"
client_network="$("$VENV_DIR/bin/python" -c 'import ipaddress,sys; print(ipaddress.ip_network(f"{sys.argv[1]}/{sys.argv[2]}", strict=False))' "$address" "$subnet_mask")"

mkdir -p "$private_dir" "$ca_dir"
chmod 700 "$private_dir" "$ca_dir"
export BEE_TOKEN_CAPTURE_FILE="$token_file"
export BEE_PROXY_CLIENT_NETWORK="$client_network"

echo "iPhone HTTP proxy: $address, port 8080"
echo "Allowed clients: $client_network"
echo "Open http://mitm.it in iPhone Safari after setting that proxy."
echo "The proxy saves only an accepted x-bee-token and stops automatically."
echo "Press Control-C to stop without capturing."

set +e
"$VENV_DIR/bin/mitmdump" \
  --listen-host "$address" \
  --listen-port 8080 \
  --set block_global=false \
  --set "confdir=$ca_dir" \
  --set flow_detail=0 \
  --set termlog_verbosity=error \
  --scripts "$ROOT_DIR/Tools/capture.py"
capture_status=$?
set -e

if [[ -s "$token_file" ]]; then
  echo "Capture complete. The token is in $token_file (mode 600)."
else
  echo "Proxy stopped without a captured token."
fi
exit "$capture_status"
