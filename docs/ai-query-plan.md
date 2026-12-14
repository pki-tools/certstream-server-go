# Plan: natural-language queries ("Ask") for certstream-web

Status: draft plan, nothing built yet. Written 2026-12-14.

## Goal

A page in certstream-web where a signed-in user types a question such as
"Which CAs issued the most EV certificates for banks last month?" and gets
back a small dashboard: a one-paragraph answer, and one to six panels, each a
table, chart, single number or pivot. Every panel is backed by a ClickHouse
SQL query that can be read, opened in the SQL page, exported, or saved as a
live dashboard. A drop-down chooses the model.

## Recommendation in one paragraph

Use **Workers AI** for the models, called **from certstream-web itself**
(Go) through an **AI Gateway**. **Don't deploy a Worker.** The agent loop
(prompting, tool calls, checking SQL, running it) belongs next to ClickHouse
and next to the read-only guards, users, quotas and logs that certstream-web
already has. A Worker would need ClickHouse reachable from Cloudflare
(through a Cloudflare Tunnel plus Access), plus a second deployment and a
second copy of the secrets, and it adds nothing the gateway does not already
give: analytics, logging, rate limiting and caching. So the "deployment" is a
one-off Cloudflare setup (a script, below), an API token stored on the
server, and an `ai:` section in the config. A Worker is still worth it later
for one case: an MCP server that outside chat clients connect to (phase 4).
That case is weighed below too.

## How a question is answered

```
browser ──question, model──▶ certstream-web ──chat + tools──▶ AI Gateway ──▶ Workers AI model
   ▲                            │    ▲                                      │
   │ progress (SSE), dashboard  │    └──────────tool calls──────────────────┘
   └────────────────────────────┤
                                ▼
                     ClickHouse (readonly=1, SELECT-only user, limits)
```

1. The server builds the prompt: the instructions, a written description of
   the schema, query patterns, value hints and examples (see "Context"
   below), today's date, and the question. A follow-up question also carries
   the previous dashboard.
2. It calls the model with three tools, and allows at most 6 steps:
   - `find_values(field, text)` looks up real values, so "Google" resolves to
     `ca_owner = 'Google Trust Services'` and "Let's Encrypt R10" to an exact
     `issuer_cn`. It runs a fixed, parameterised query
     (`SELECT value, count() … WHERE positionCaseInsensitive(value, {t}) LIMIT 20`)
     on `ca_owner`, `issuer_cn`, `subject_o`, `subject_c`, `ct_log_url`,
     `validation_type`, `key_type` or `sig_alg`.
   - `run_query(sql)` checks and runs a query (see "Guards") and returns the
     column names and types, the row count, up to 20 rows (long cells cut
     short) or the error. The model uses it to check its own work.
   - `show_dashboard(spec)` ends the loop with the dashboard (format below).
3. The server checks every panel's SQL, runs it with the panel limits, and
   streams the panels to the browser as they finish.
4. If a panel fails, the error goes back to the model for up to two repairs.
   A panel that still fails is shown with its error and SQL rather than
   being dropped.

A model without tool support gets one JSON-mode call
(`response_format: {type: "json_schema", …}`) that returns the dashboard
directly. Value hints in the prompt stand in for `find_values`, and the same
repair step follows. The mode is set per model in the config, and the setup
script tests which models handle tools.

### Dashboard format (what the model returns)

```json
{
  "title": "EV certificates for banks, November 2026",
  "answer": "DigiCert issued 61% of them, then Sectigo (22%) ...",
  "panels": [
    {
      "title": "EV certificates per CA",
      "sql": "SELECT ca_owner, count() AS certs FROM ctlogs.cert_orgs FINAL WHERE ... GROUP BY ca_owner ORDER BY certs DESC LIMIT 20",
      "viz": "bar",
      "x": "ca_owner",
      "y": ["certs"],
      "note": "Organisation names containing 'bank'."
    }
  ]
}
```

- `viz` is one of `table`, `stat` (a single number), `bar` (categories,
  largest first), `column` or `line` (over time, with an optional `series`
  column for up to 8 series), or `pivot` (`rows`, `cols`, `value`).
- Pie charts are left out on purpose: bars read more accurately.
- The server checks the JSON against a schema, and that `x`, `y` and
  `series` name columns the query actually returns. A mismatch is sent back
  as an error, like a failed query.

### Context the model gets

The context is about 4–6k tokens. It is built from files compiled into the
binary and versioned with `ct_db_schema.sql`:

- **Schema notes** (`ai/schema.md`). Every table and column of `certs` and
  the lookup tables, in words: what `fqdn_rev` is and how wildcards are
  stored; that `serial_number` is raw bytes (show it with
  `lower(hex(...))`); and that `ca_owner` comes from CCADB.
- **Query patterns**, taken from Section 6 of `ct_db_schema.sql`:
  - Look up by name, domain or organisation through the lookup tables with
    `(not_before, serial_number) IN (…)`, and never by scanning `certs`.
  - Use `FINAL` when reading `certs`.
  - Use `cert_stats_daily` with `uniqCombinedMerge(14)` for CA counts over
    time.
  - Filter on `not_after > now()` for certificates still valid.
  - Always add a `LIMIT`.
  - No `SETTINGS` or `FORMAT` clauses (refused under `readonly=1`).
- **Value hints**, refreshed hourly by the server: every `ca_owner` value
  (about a hundred), the 200 most common `issuer_cn` values with their
  owners, and the CT logs.
- **Examples**: 10–15 question → dashboard pairs, written by hand at first.
  In phase 3 they are added to from answers users marked as good (after an
  admin approves them).

## Guards on model-written SQL

The model is treated as an untrusted user of the SQL page, plus a little
more:

| Guard | Status |
|---|---|
| Sent with `readonly=1`, `max_execution_time`, `max_memory_usage`, cancelled on disconnect | exists |
| ClickHouse user with only `GRANT SELECT ON ctlogs.*` | exists (documented); **checked by phase 1** |
| One statement only, `SELECT` or `WITH`, no `FORMAT`, `SETTINGS` or `INTO OUTFILE` | new: syntax checked with `EXPLAIN AST` first |
| Cost check: `EXPLAIN ESTIMATE` rows above `ai.max_rows_estimate` (default 2,000,000,000) refused, with a hint to use the lookup tables | new |
| Row caps: 5,000 rows per chart panel, `limits.sql_rows` per table panel | new |
| Lower time limit for AI queries (`ai.query_timeout`, default 30s) | new |

These were tested on the local ClickHouse (26.11) with the read-only
`webro` user:

- `url()` and `remote()` were refused for lack of grants.
- `file()` was refused for lack of a grant even inside `user_files`.
- `system.users` and `system.processes` were refused.
- `SETTINGS` was refused under `readonly=1`.
- `EXPLAIN ESTIMATE` worked.
- With the fully privileged default user, `readonly=1` alone still refused
  `url()`.

The grant matters all the same: a broader user could read other databases
and `system.query_log`. In phase 1 the Ask page will not start unless
`SHOW GRANTS` lists nothing beyond `SELECT` on the configured database. An
override, `ai.allow_broad_grants: true`, is available for test setups.

### Prompt injection

Certificate fields are chosen by whoever requested the certificate:
`subject_o`, SANs and `issuer_cn` on private CAs. Rows that `run_query`
returns could therefore contain text written to steer the model. The worst
it can do here is make the model write a different read-only query or
misleading text, because:

- tool results are fenced and labelled as data, not instructions;
- model text is shown with `textContent` only: no HTML, Markdown, links or
  images, so nothing can be exfiltrated through a URL;
- SQL from the model passes the same guards as anyone's;
- `ai.send_rows: false` sends only column names, row counts and errors back
  to the model. The model can't check results as well, but no row data
  leaves the server.

### What leaves the server

The question, the context above, tool results (CT data, which is public
anyway, unless `send_rows` is off) and the model's own output. Nothing about
users goes to Cloudflare. A `metadata` tag in the request carries a
per-user hash, so the gateway logs can tell users apart without
identifying them.

## Models and the drop-down

The drop-down lists only the models named in the config, so an admin
controls cost and quality. The browser remembers the last model chosen.

```yaml
ai:
  models:
    - id: "@cf/openai/gpt-oss-120b"
      label: "GPT-OSS 120B (balanced)"
      mode: tools
    - id: "@cf/qwen/qwen3.8-27b"
      label: "Qwen 3.8 27B"
      mode: tools
    - id: "@cf/zai-org/glm-5.2"
      label: "GLM-5.2 (agentic, larger context)"
      mode: tools
    - id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
      label: "Llama 3.3 70B (JSON mode)"
      mode: json
    - id: "@cf/openai/gpt-oss-20b"
      label: "GPT-OSS 20B (fast, cheap)"
      mode: tools
  default_model: "@cf/openai/gpt-oss-120b"
```

The list above is a **starting point to test, not a decision**. The Workers
AI catalogue changes monthly, and Cloudflare has announced deprecations for
several tool-capable models (for example GLM-4.7-Flash, Gemma 4 26B and Kimi
K2.6). The final list comes from phase 0:

- the setup script lists the current text-generation models and tests each
  one's tool calling;
- the eval harness then measures accuracy, speed and cost on our own
  questions.

At startup the server also checks the configured IDs against
`/ai/models/search`. Models that have gone are logged and hidden instead of
failing at query time.

### Cost

Prices are from the Workers AI pricing page. Workers AI bills in Neurons at
$0.011 per 1,000, with 10,000 Neurons free per day; use beyond that needs
the Workers Paid plan.

A typical question takes 3–4 model calls of about 6k tokens in and 500 out.
With `gpt-oss-120b` ($0.35 per million tokens in, $0.75 per million out)
that is about **$0.01 per question**, so the daily free allowance covers
roughly 10 questions. Three controls keep spending bounded:

- a per-user daily limit in certstream-web (`ai.daily_questions_per_user`,
  default 50);
- a whole-site daily Neuron budget (`ai.daily_neuron_budget`): the page
  refuses new questions once the estimate reaches it;
- the gateway's own rate limit, as a backstop.

## UI

New page **Ask** (`/ask`), next to Search and SQL:

- A question box with the model drop-down, an Ask button, and a few example
  questions to click.
- A progress line streamed with Server-Sent Events: "Looking up CA names…",
  "Running query 2 of 3…". Each step can be expanded to show its SQL.
- The answer paragraph, then a grid of panels. Each panel has a title, a
  chart or table, a note and a menu:
  - show the SQL;
  - open it in the SQL page (through the existing `#query` link);
  - export it as CSV or XLSX (through the existing `/export`);
  - show it as a table.
- A box under the dashboard for follow-ups ("only EV", "by month instead").
  It sends the previous dashboard along with the new question.
- **Save** stores the dashboard under a name at `/dashboards/{id}`, listed
  at `/dashboards`. A saved dashboard re-runs its SQL live with no model
  call, so it costs nothing to reopen or share with other users. It has a
  refresh button and its created/updated times.
- Thumbs up and down on each answer.

New chart parts go into `static/table.js`, built to the same rules as the
existing summary chart:

- a line chart for time series with up to 8 series, with a legend and a
  fixed categorical palette, checked with the dataviz palette validator in
  light and dark mode;
- a stacked column chart;
- a stat tile.

Bar, column and pivot already exist.

## Storage (SQLite, same database)

```sql
CREATE TABLE ai_runs (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL,
  created INTEGER NOT NULL,
  model TEXT NOT NULL,
  question TEXT NOT NULL,
  parent_id INTEGER,              -- follow-up of
  spec TEXT,                      -- final dashboard JSON
  steps TEXT,                     -- tool calls and results, for debugging
  prompt_tokens INTEGER, completion_tokens INTEGER, neurons_est INTEGER,
  millis INTEGER,
  status TEXT NOT NULL,           -- ok, error, refused, quota
  error TEXT,
  feedback INTEGER                -- -1, 0, 1
);
CREATE INDEX ai_runs_email ON ai_runs (email, created);

CREATE TABLE dashboards (
  id TEXT PRIMARY KEY,            -- random, used in the URL
  owner TEXT NOT NULL,
  name TEXT NOT NULL,
  spec TEXT NOT NULL,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  run_id INTEGER                  -- the ai_runs row it came from
);
```

New commands:

- `certstream-web ai-usage [-days 7]`: questions, users, tokens, estimated
  cost and errors per model.
- `certstream-web ai-check`: tests the configured token, gateway and each
  model from the server.
- `certstream-web eval`: see phase 0.

## Phases

**Phase 0: Cloudflare setup and a model bake-off (CLI only).**
- `scripts/cloudflare-ai-setup.sh` (below).
- The Workers AI client in Go: the OpenAI-compatible chat completions
  endpoint through the gateway, with tools and JSON mode, retries on 429
  and 5xx, and a timeout.
- The agent loop as a library, shared later by the page.
- `certstream-web eval -model X [-model Y]` runs `ai/evals/questions.yaml`:
  about 40 questions, each with a reference SQL. A question passes when the
  model's panel returns the same rows (compared as sets; order is checked
  where the question asks for it) and, for name, domain and org questions,
  reads through a lookup table.
- The report gives, per model: pass rate, median and p95 latency, tokens
  and estimated cost.
- Result: the model list and default, backed by numbers.

**Phase 1: Ask page MVP.**
- The page and SSE progress.
- Dashboards with the table, stat, bar, column and pivot panels.
- The guards, quotas and grant check.
- `ai_runs` logging and `ai-usage`.
- The config section and the README section.

**Phase 2: Dashboards.**
- Save, list and share dashboards, with live re-runs.
- Follow-up questions.
- Line, stacked column and multi-series charts.
- Export per panel.
- Thumbs up and down.

**Phase 3: Getting better with use.**
- Good answers become examples once an admin approves them with
  `certstream-web ai-examples approve ID`.
- Examples chosen by similarity to the question, using a Workers AI
  embedding model, instead of always sending all of them.
- Value hints extended to the most common organisations.
- An admin page with cost and errors.

**Phase 4 (optional): MCP for outside chat clients.** This would let tools
such as Claude Desktop query the data directly.

- Recommended: an MCP endpoint (streamable HTTP) inside certstream-web. It
  would offer the same `find_values` and `run_query` tools, behind
  per-user API tokens issued with `certstream-web token create EMAIL`.
  ClickHouse stays private and nothing new is deployed.
- The Worker alternative: an MCP server on Cloudflare (the Agents SDK with
  `McpAgent` and OAuth). It would reach ClickHouse through a Cloudflare
  Tunnel protected by an Access service token. Worth it only if the MCP
  server must be reachable when certstream-web is not, or should sit behind
  Cloudflare's OAuth. If it's chosen, it gets a `workers/mcp` project with
  `wrangler.jsonc`, `wrangler deploy` and a GitHub Actions deploy job.

## Configuration (phase 1)

```yaml
ai:
  enabled: true
  account_id: "0123456789abcdef0123456789abcdef"
  # Runtime token: Account → Workers AI → Read, and Account → AI Gateway →
  # Run if the gateway requires authentication. Kept in a file readable
  # only by the service.
  api_token_file: /etc/certstream-web/cloudflare-token
  gateway: certstream-web        # "" calls Workers AI directly, without a gateway
  models: [...]                  # as above
  default_model: "@cf/openai/gpt-oss-120b"
  max_steps: 6
  query_timeout: 30s
  max_rows_estimate: 2000000000
  send_rows: true
  daily_questions_per_user: 50
  daily_neuron_budget: 200000    # about $2.20 a day
```

Endpoints used (both OpenAI-compatible, so one client covers them):

- through the gateway:
  `https://gateway.ai.cloudflare.com/v1/{account_id}/{gateway}/compat/chat/completions`
  with `"model": "workers-ai/@cf/…"`, the header
  `Authorization: Bearer <token>`, and, when the gateway requires
  authentication, `cf-aig-authorization: Bearer <token>`;
- directly:
  `https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions`
  with `"model": "@cf/…"`.

The server needs outbound HTTPS to `gateway.ai.cloudflare.com` and
`api.cloudflare.com`.

## Deployment process

Everything below is done once per Cloudflare account. Steps 1 and 2 are in
the Cloudflare dashboard; the rest is scripted.

1. **Account.** Workers AI works on the free plan, within 10,000 Neurons a
   day. For more, switch to Workers Paid (Workers & Pages → Plans). Note
   the **account ID** (Workers & Pages → Overview, right-hand side).
2. **Two API tokens** (My Profile → API Tokens, or the account's API Tokens
   page → Create Token → Custom token):
   - **Setup token**, used only by the setup script and then deleted:
     Account → AI Gateway → Edit; Account → Workers AI → Read.
   - **Runtime token**, which stays on the server: Account → Workers AI →
     Read; Account → AI Gateway → Run.
   - Limit both to this one account. Optionally restrict the runtime token
     to the server's IP addresses (Client IP Address Filtering) and give it
     an expiry date.
3. **Run the setup script** from any machine with `curl` and `jq`:
   ```sh
   CF_ACCOUNT_ID=... CF_SETUP_TOKEN=... CF_RUNTIME_TOKEN=... \
     ./scripts/cloudflare-ai-setup.sh
   ```
   It:
   - checks both tokens;
   - creates or updates the `certstream-web` gateway, with authentication,
     logs, a rate limit and a short cache;
   - lists the current text-generation models;
   - sends each candidate model a test request through the gateway that
     needs a tool call, and records whether it called the tool;
   - prints an `ai:` config block for the models that passed.
   It is safe to run again, for example after Cloudflare adds models.
4. **Install the runtime token on the server:**
   ```sh
   install -m 0640 -g certstream-web /dev/null /etc/certstream-web/cloudflare-token
   printf '%s\n' "$CF_RUNTIME_TOKEN" > /etc/certstream-web/cloudflare-token
   ```
5. **Config:** paste the printed `ai:` block into
   `/etc/certstream-web/certstream-web.yaml` and adjust the labels, quotas
   and budget.
6. **Check from the server, then restart:**
   ```sh
   sudo -u certstream-web certstream-web -config /etc/certstream-web/certstream-web.yaml ai-check
   systemctl restart certstream-web
   ```
7. **Delete the setup token** in the dashboard.

Ongoing operation:

- **Monitoring:**
  - AI → AI Gateway → `certstream-web` → Analytics and Logs (requests,
    tokens, cost, errors);
  - `certstream-web ai-usage` on the server;
  - `journalctl -u certstream-web` for refusals and repairs.
- **Rotating the token:** create a new runtime token, write it to the file,
  restart, delete the old one.
- **Model changes:** rerun the setup script, update `models:`, restart. The
  startup check logs any configured model Cloudflare has retired.
- **Switching it off:** `ai.enabled: false` and restart. Search and SQL are
  unaffected.

### `scripts/cloudflare-ai-setup.sh`

Draft for phase 0, not yet run against a real account: this environment
cannot reach Cloudflare. In particular, check these against the API
reference when it is first run:

- the gateway field `rate_limiting_technique`;
- the shape of the `properties` field in the model search result.

```bash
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
echo "== certstream-web config (edit labels; test with: certstream-web ai-check)"
cat <<EOF
ai:
  enabled: true
  account_id: "$CF_ACCOUNT_ID"
  api_token_file: /etc/certstream-web/cloudflare-token
  gateway: $GATEWAY_ID
  models:
EOF
for m in "${passed[@]}"; do
  printf '    - id: "%s"\n      label: "%s"\n      mode: tools\n' "$m" "${m##*/}"
done
[ ${#passed[@]} -gt 0 ] && printf '  default_model: "%s"\n' "${passed[0]}"
```

## Decisions for you

The defaults I'd use unless told otherwise:

1. **Who gets the Ask page:** every invited user, or only those flagged
   with `certstream-web ai-grant EMAIL`? Default: every user, with the
   per-user daily limit.
2. **Budget:** default `daily_neuron_budget` of 200,000, about $2.20 a day,
   or roughly 200 questions.
3. **Row data to Cloudflare:** `send_rows: true` by default, since CT data
   is public and the answers are noticeably better when the model can
   check its results.
4. **Saved dashboards:** visible to all users, or private to the owner
   unless shared? Default: visible to all, which is simpler and suits a
   small invited team.
5. **Phase 4 (MCP):** in or out of scope for now? Default: out until
   phases 0–2 are done.

## Sources

- Workers AI function calling: https://developers.cloudflare.com/workers-ai/features/function-calling/
- Workers AI JSON mode: https://developers.cloudflare.com/workers-ai/features/json-mode/
- Workers AI models catalogue: https://developers.cloudflare.com/workers-ai/models/
- Workers AI OpenAI-compatible endpoints: https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/
- Workers AI pricing: https://developers.cloudflare.com/workers-ai/platform/pricing/
- Workers AI changelog (new models, deprecations): https://developers.cloudflare.com/changelog/product/workers-ai/
- AI Gateway getting started: https://developers.cloudflare.com/ai-gateway/get-started/
- AI Gateway REST API: https://developers.cloudflare.com/ai-gateway/usage/rest-api/
- AI Gateway unified (OpenAI-compatible) API: https://developers.cloudflare.com/ai-gateway/usage/chat-completion/
- Create a gateway (API): https://developers.cloudflare.com/api/resources/ai_gateway/methods/create/
- Model and task search (API): https://developers.cloudflare.com/api/resources/ai/
