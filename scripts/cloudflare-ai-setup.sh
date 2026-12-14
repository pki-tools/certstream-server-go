#!/usr/bin/env bash
# Prepare a Cloudflare account for certstream-web's Ask page: check tokens,
# create or update the AI Gateway, find text-generation models that can
# call tools, and print the matching certstream-web config.
#
#   CF_ACCOUNT_ID=... CF_SETUP_TOKEN=... CF_RUNTIME_TOKEN=... ./cloudflare-ai-setup.sh
#
# Optional: GATEWAY_ID (certstream-web), RATE_LIMIT (requests per minute, 60),
# CACHE_TTL (seconds, 300), MODELS (space-separated IDs to test instead of
# all text-generation models).
set -euo pipefail

: "${CF_ACCOUNT_ID:?set CF_ACCOUNT_ID}"
: "${CF_SETUP_TOKEN:?set CF_SETUP_TOKEN (AI Gateway Edit, Workers AI Read)}"
: "${CF_RUNTIME_TOKEN:?set CF_RUNTIME_TOKEN (Workers AI Read, AI Gateway Run)}"
GATEWAY_ID=${GATEWAY_ID:-certstream-web}
RATE_LIMIT=${RATE_LIMIT:-60}
CACHE_TTL=${CACHE_TTL:-300}

command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

API=https://api.cloudflare.com/client/v4
ACCT=$API/accounts/$CF_ACCOUNT_ID

# api TOKEN METHOD URL [JSON] prints the response body; fails on success=false.
api() {
  local token=$1 method=$2 url=$3 body=${4:-}
  local out
  out=$(curl -sS -X "$method" -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' ${body:+--data "$body"} "$url")
  if [ "$(jq -r '.success // false' <<<"$out" 2>/dev/null)" != true ]; then
    local why="no response"
    [ -n "$out" ] && why=$(jq -c '.errors // .' <<<"$out" 2>/dev/null || printf '%s' "$out")
    echo "$method $url failed: $why" >&2
    return 1
  fi
  printf '%s' "$out"
}

verify_token() { # account-owned tokens and user tokens verify at different paths
  api "$1" GET "$ACCT/tokens/verify" >/dev/null 2>&1 || api "$1" GET "$API/user/tokens/verify" >/dev/null
}

echo "== Checking tokens"
verify_token "$CF_SETUP_TOKEN"   && echo "setup token: ok"
verify_token "$CF_RUNTIME_TOKEN" && echo "runtime token: ok"

echo "== AI Gateway '$GATEWAY_ID'"
settings=$(jq -nc --argjson rl "$RATE_LIMIT" --argjson ttl "$CACHE_TTL" '{
  cache_ttl: $ttl, cache_invalidate_on_update: true, collect_logs: true,
  rate_limiting_interval: 60, rate_limiting_limit: $rl,
  rate_limiting_technique: "sliding", authentication: true }')
if api "$CF_SETUP_TOKEN" GET "$ACCT/ai-gateway/gateways/$GATEWAY_ID" >/dev/null 2>&1; then
  api "$CF_SETUP_TOKEN" PUT "$ACCT/ai-gateway/gateways/$GATEWAY_ID" "$settings" >/dev/null
  echo "updated"
else
  api "$CF_SETUP_TOKEN" POST "$ACCT/ai-gateway/gateways" \
    "$(jq -c --arg id "$GATEWAY_ID" '. + {id: $id}' <<<"$settings")" >/dev/null
  echo "created"
fi

echo "== Text-generation models"
if [ -z "${MODELS:-}" ]; then
  MODELS=""
  page=1
  while :; do
    out=$(api "$CF_RUNTIME_TOKEN" GET "$ACCT/ai/models/search?task=Text%20Generation&per_page=100&page=$page")
    names=$(jq -r '.result[].name' <<<"$out")
    [ -z "$names" ] && break
    MODELS="$MODELS $names"
    # Show what the catalogue says each model can do.
    jq -r '.result[] | "  \(.name)  \([.properties[]? | select(.property_id | test("function|json|context|deprecat|planned"; "i")) | "\(.property_id)=\(.value)"] | join(" "))"' <<<"$out"
    page=$((page + 1))
  done
fi

echo "== Testing tool calls through the gateway"
URL="https://gateway.ai.cloudflare.com/v1/$CF_ACCOUNT_ID/$GATEWAY_ID/compat/chat/completions"
passed=()
for m in $MODELS; do
  body=$(jq -nc --arg m "workers-ai/$m" '{
    model: $m, max_tokens: 300,
    messages: [{role: "user", content: "How many certificates did Lets Encrypt issue today? Use the tool."}],
    tools: [{type: "function", function: {
      name: "run_query", description: "Run a ClickHouse SQL query",
      parameters: {type: "object", properties: {sql: {type: "string"}}, required: ["sql"]}}}]}')
  start=$(date +%s%N)
  out=$(curl -sS "$URL" -H "Authorization: Bearer $CF_RUNTIME_TOKEN" \
    -H "cf-aig-authorization: Bearer $CF_RUNTIME_TOKEN" -H 'Content-Type: application/json' \
    --data "$body" || true)
  ms=$(( ($(date +%s%N) - start) / 1000000 ))
  if jq -e '.choices[0].message.tool_calls[0].function.name == "run_query"' <<<"$out" >/dev/null 2>&1; then
    printf '  %-55s tools: yes  %5d ms\n' "$m" "$ms"
    passed+=("$m")
  else
    err=$(jq -r '.error.message // .errors[0].message // empty' <<<"$out" 2>/dev/null | head -c 100)
    printf '  %-55s tools: no   %5d ms %s\n' "$m" "$ms" "$err"
  fi
done

echo
echo "== certstream-web config (edit labels and prices; then run certstream-web ai-check)"
cat <<EOF
ai:
  enabled: true
  providers:
    cloudflare:
      type: workers-ai
      account_id: "$CF_ACCOUNT_ID"
      gateway: $GATEWAY_ID
      api_key_file: /etc/certstream-web/cloudflare-token
  models:
EOF
for m in "${passed[@]}"; do
  printf '    - id: "%s"\n      provider: cloudflare\n      label: "%s"\n      mode: tools\n      price_in: 0    # USD per million tokens, from the pricing page\n      price_out: 0\n' "$m" "${m##*/}"
done
[ ${#passed[@]} -gt 0 ] && printf '  default_model: "cloudflare:%s"\n' "${passed[0]}"
echo
echo "Models that answered without calling the tool can still be used with mode: json."
