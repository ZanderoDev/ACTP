#!/usr/bin/env bash
set -euo pipefail
app=$1
dir=$(mktemp -d)
sock="$dir/gateway.sock"
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
mkdir -m 755 "$dir/public"
if timeout 3 "$app" --home "$dir" serve --uds "$dir/public/test.sock"; then exit 1; else [[ $? != 124 ]]; fi
echo keep > "$sock"
if timeout 3 "$app" --home "$dir" serve --uds "$sock"; then exit 1; else [[ $? != 124 ]]; fi
grep -qx keep "$sock"
rm "$sock"
token=$("$app" --home "$dir" tokens create --principal qa --harness uds | jq -er .bearer_token)
"$app" --home "$dir" serve --uds "$sock" &
pid=$!
for i in {1..100}; do [[ -S $sock ]] && break; sleep .05; done
request() { curl -sS --max-time 5 --unix-socket "$sock" "$@"; }
request -f http://localhost/health | jq -e '.service=="actp-gateway"'
[[ $(request -o /dev/null -w '%{http_code}' -d '{}' http://localhost/mcp) == 401 ]]
request -f -H "Authorization: Bearer $token" -H 'MCP-Protocol-Version: 2026-07-28' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://localhost/mcp | jq -e '.result.tools|map(.name)==["actp.find","actp.run"]'
kill -TERM "$pid"
wait "$pid" || true
pid=
[[ ! -e $sock ]]
