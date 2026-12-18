#!/usr/bin/env bash
# Offline checks of save-to: lib/save.sh against a mock of GitHub's OIDC endpoint, Opteryx's
# token exchange and the Upload API (test/mock_opteryx.py). Every path must exit 0, and every
# failure must say so in an annotation, in the summary and as saved=false.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../lib"; rules="$here/../rules.json"; fx="$here/fixtures"
tmp="$(mktemp -d)"; trap 'kill "${mock:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT
port=$((20000 + RANDOM % 20000))

ctx='{"scanned_at":"2026-12-14T10:00:00Z","target":"dir:test","repository":"o/r","commit_sha":"abc","ref":"refs/heads/main","workflow":"ci","run_id":42,"run_attempt":1}'
jq -c --slurpfile signals "$fx/signals.json" --slurpfile rules "$rules" --argjson names '["kev"]' \
  --argjson ctx "$ctx" -L "$lib" -f "$lib/record.jq" "$fx/grype.json" > "$tmp/record.ndjson"

# Run save.sh against the mock refusing $1, with the record $2 (default: the fixture's).
run() {
  : > "$tmp/log"; : > "$tmp/summary"; : > "$tmp/outputs"
  python3 "$here/mock_opteryx.py" "$port" "$1" "$tmp/log" & mock=$!
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
  env -i PATH="$PATH" HOME="$HOME" \
    FIREBREAK_SAVE_TO="${SAVE_TO:-acme.scans.firebreak}" FIREBREAK_SAVE_AS="${SAVE_AS:-}" FIREBREAK_RECORD="${2-$tmp/record.ndjson}" \
    FIREBREAK_CHECKS_RECORD="${CHECKS:-}" FIREBREAK_TARGET=dir:test FIREBREAK_GATE_OUTCOME="${OUTCOME:-success}" \
    FIREBREAK_UPLOAD_URL="http://127.0.0.1:$port" FIREBREAK_TOKEN_URL="http://127.0.0.1:$port/token" \
    ACTIONS_ID_TOKEN_REQUEST_URL="${OIDC_URL-http://127.0.0.1:$port/oidc?api-version=2.0}" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-token \
    GITHUB_STEP_SUMMARY="$tmp/summary" GITHUB_OUTPUT="$tmp/outputs" \
    GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1 GITHUB_SHA=abc \
    bash "$lib/save.sh" > "$tmp/stdout" 2>&1 || { echo "save.sh exited non-zero ($1)"; cat "$tmp/stdout"; exit 1; }
  kill "$mock"; wait "$mock" 2>/dev/null || true
}
calls() { jq -r .call "$tmp/log" | paste -sd, -; }
expect_saved() { grep -qx "saved=$1" "$tmp/outputs" || { echo "$2: outputs: $(cat "$tmp/outputs")"; cat "$tmp/stdout"; exit 1; }; }
expect_said() {
  grep -q "::warning title=Firebreak: scan not saved::Not saved to acme.scans.firebreak: .*$1" "$tmp/stdout" \
    || { echo "$2: no warning matching '$1'"; cat "$tmp/stdout"; exit 1; }
  grep -q "Not saved to \`acme.scans.firebreak\`:.*$1" "$tmp/summary" || { echo "$2: summary"; cat "$tmp/summary"; exit 1; }
}

# The whole flow: OIDC token, exchange, a declared contract appending to the named dataset,
# the record as one NDJSON file, an idempotent commit.
run none
[ "$(calls)" = "oidc,token,negotiate,data,commit" ] || { echo "happy path calls: $(calls)"; exit 1; }
expect_saved true "happy path"
jq -e 'select(.call == "oidc") | .audience == "https://authenticate.opteryx.app"' "$tmp/log" > /dev/null
jq -e 'select(.call == "token") | .grant_type == "urn:ietf:params:oauth:grant-type:token-exchange" and .subject_token == "github-jwt"' "$tmp/log" > /dev/null
jq -e --slurpfile cols "$lib/record-schema.json" 'select(.call == "negotiate")
  | .contract == {target: {workspace: "acme", collection: "scans", dataset: "firebreak"},
                  schema: {mode: "declared", columns: $cols[0]}, on_conflict: "append"}
    and .sample_name == "record.ndjson" and .sample_lines == 5' "$tmp/log" > /dev/null \
  || { echo "negotiate request:"; grep negotiate "$tmp/log"; exit 1; }
jq -e 'select(.call == "data") | .lines == 5 and .file_name == "record.ndjson"' "$tmp/log" > /dev/null
jq -e 'select(.call == "commit") | (.idempotency_key | startswith("firebreak-")) and (.body.message | contains("actions/runs/42"))' "$tmp/log" > /dev/null
grep -q "saved 5 row(s) to acme.scans.firebreak (snapshot snap-1)" "$tmp/summary"
grep -q "::add-mask::opteryx-jwt" "$tmp/stdout"
# No save-as: the exchange names no client. With it: the client is sent, and nothing else changes.
jq -e 'select(.call == "token") | .client_id == null' "$tmp/log" > /dev/null
SAVE_AS=acme_ci run none; expect_saved true "save-as"
jq -e 'select(.call == "token") | .client_id == "acme_ci"' "$tmp/log" > /dev/null \
  || { echo "save-as not sent:"; grep token "$tmp/log"; exit 1; }

# With branch-advice's checks: a second upload, to COLLECTION.github_configuration with github-configuration-schema.json's columns.
printf '%s\n' '{"checked_at":"2026-12-14T10:00:00Z","repository":"o/r","branch":"main","commit_sha":"abc","ref":null,"workflow":null,"run_id":42,"run_attempt":1,"check_id":"branch_protected","check_name":"x","severity":"high","passed":false,"evidence":"e","fix":"f"}' > "$tmp/checks.ndjson"
CHECKS="$tmp/checks.ndjson" run none; expect_saved true "checks"
[ "$(calls)" = "oidc,token,negotiate,data,commit,negotiate,data,commit" ] || { echo "checks calls: $(calls)"; exit 1; }
jq -s -e --slurpfile cols "$lib/github-configuration-schema.json" '[.[] | select(.call == "negotiate")][1]
  | .contract.target == {workspace: "acme", collection: "scans", dataset: "github_configuration"}
    and .contract.schema.columns == $cols[0] and .sample_lines == 1' "$tmp/log" > /dev/null \
  || { echo "checks negotiate:"; grep negotiate "$tmp/log"; exit 1; }
grep -q "saved 1 row(s) to acme.scans.github_configuration" "$tmp/summary" || { echo "checks summary"; cat "$tmp/summary"; exit 1; }
# The checks' save failing is a warning only: the scan is saved, and saved=true.
CHECKS="$tmp/checks.ndjson" run checks; expect_saved true "checks refused"
grep -q "::warning title=Firebreak: checks not saved::Configuration checks not saved to acme.scans.github_configuration: the Upload API refused the contract" "$tmp/stdout" \
  || { echo "checks refused: no warning"; cat "$tmp/stdout"; exit 1; }
[ "$(calls)" = "oidc,token,negotiate,data,commit,negotiate" ] || { echo "checks refused calls: $(calls)"; exit 1; }
# save-to naming github_configuration itself: the scan is saved there, the checks are not.
SAVE_TO=acme.scans.github_configuration CHECKS="$tmp/checks.ndjson" run none; expect_saved true "checks collide"
[ "$(calls)" = "oidc,token,negotiate,data,commit" ] || { echo "checks collide calls: $(calls)"; exit 1; }
grep -q "::warning title=Firebreak: checks not saved::.*save-to names acme.scans.github_configuration itself" "$tmp/stdout" \
  || { echo "checks collide: no warning"; cat "$tmp/stdout"; exit 1; }

# The record's columns are exactly the declared ones, in every row.
jq -e -s --slurpfile cols "$lib/record-schema.json" 'all(.[]; keys == ($cols[0] | map(.name) | sort))' "$tmp/record.ndjson" > /dev/null \
  || { echo "record columns differ from record-schema.json"; exit 1; }

# Each failure: exit 0, saved=false, the reason in the annotation and summary, the verdict restated.
OUTCOME=failure run token;     expect_saved false token;     expect_said "Opteryx refused this workflow's OIDC token (authentication failed)" token
grep -q "The gate's verdict stands: it failed" "$tmp/summary"
run oidc;      expect_saved false oidc;      expect_said "GitHub would not issue an OIDC token" oidc
run negotiate; expect_saved false negotiate; expect_said "refused the contract: you may not create acme.scans.firebreak" negotiate
run blocking;  expect_saved false blocking;  expect_said "would not take these columns: extra: 'extra' is not declared" blocking
[ "$(calls)" = "oidc,token,negotiate,abandon" ] || { echo "blocking calls: $(calls)"; exit 1; }
run data;      expect_saved false data;      expect_said "refused the rows: scanned_at row 0 is not a TIMESTAMP" data
[ "$(calls)" = "oidc,token,negotiate,data,abandon" ] || { echo "data calls: $(calls)"; exit 1; }
run commit;    expect_saved false commit;    expect_said "would not commit the rows: catalog unavailable" commit
run short;     expect_saved false short;     expect_said "the commit reports 4 rows written, not 5" short
grep -q "The gate's verdict stands: it passed" "$tmp/summary"

# Nothing to save, no OIDC permission, a malformed destination: refused before any request.
run none "";                            expect_saved false no-record;  expect_said "the scan did not finish" no-record
OIDC_URL="" run none;                   expect_saved false no-oidc;    expect_said "permissions: id-token: write" no-oidc
SAVE_TO=acme.firebreak run none || true
grep -qx "saved=false" "$tmp/outputs" && grep -q "save-to must be WORKSPACE.COLLECTION.DATASET" "$tmp/stdout"
[ ! -s "$tmp/log" ] || { echo "malformed save-to still made requests: $(calls)"; exit 1; }

echo "firebreak save-to: ok"
