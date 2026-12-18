#!/usr/bin/env bash
# Firebreak save-to: write the scan's record (one row per finding) to an Opteryx dataset, and
# branch-advice's configuration checks (one row per check) to the dataset beside it, COLLECTION.github_configuration.
#
# Environment:
#   FIREBREAK_SAVE_TO       WORKSPACE.COLLECTION.DATASET
#   FIREBREAK_SAVE_AS       optional: the Opteryx client to save as (sent as client_id in the exchange)
#   FIREBREAK_RECORD        the NDJSON record firebreak.sh wrote; empty if the scan never finished
#   FIREBREAK_CHECKS_RECORD optional: the configuration checks advice.sh wrote, saved to COLLECTION.github_configuration
#   FIREBREAK_GATE_OUTCOME  the gate step's outcome (success or failure), for the messages
#   FIREBREAK_UPLOAD_URL    the Upload API (default https://upload.opteryx.app)
#   FIREBREAK_TOKEN_URL     the token endpoint (default https://authenticate.opteryx.app/token)
#   ACTIONS_ID_TOKEN_REQUEST_URL / _TOKEN   set by GitHub when the job has id-token: write
#
# Never changes the gate's verdict: it always exits 0. A failure is a warning annotation, a line
# in the job summary and saved=false, so a pass is never silently a pass with no record.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
outputs="${GITHUB_OUTPUT:-/dev/null}"
dest="${FIREBREAK_SAVE_TO:-}"
upload="${FIREBREAK_UPLOAD_URL:-https://upload.opteryx.app}"
token_url="${FIREBREAK_TOKEN_URL:-https://authenticate.opteryx.app/token}"
audience="https://authenticate.opteryx.app"
contract_id=""

case "${FIREBREAK_GATE_OUTCOME:-}" in
  success) verdict="passed" ;;
  failure) verdict="failed" ;;
  *) verdict="${FIREBREAK_GATE_OUTCOME:-unknown}" ;;
esac

not_saved() {
  if [ -n "$contract_id" ]; then
    curl -sS -o /dev/null -X DELETE -H "Authorization: Bearer $access" "$upload/v2/contracts/$contract_id" || true
  fi
  echo "::warning title=Firebreak: scan not saved::Not saved to $dest: $*. The gate's verdict stands: it $verdict."
  { echo; echo "**Not saved to \`$dest\`:** $*. The gate's verdict stands: it $verdict."; } >> "$summary"
  echo "saved=false" >> "$outputs"
  exit 0
}

# The response's own reason: the Upload API's {"error": {"message"}}, a {"detail"}, or the start of the body.
reason() { jq -r '.error.message // .detail // empty' "$1" 2>/dev/null | head -c 300 | grep . || head -c 300 "$1" 2>/dev/null; }

# --- what and where --------------------------------------------------------------------------
IFS=. read -r workspace collection dataset extra <<<"$dest"
[ -n "$workspace" ] && [ -n "$collection" ] && [ -n "$dataset" ] && [ -z "${extra:-}" ] \
  || not_saved "save-to must be WORKSPACE.COLLECTION.DATASET"
record="${FIREBREAK_RECORD:-}"
[ -n "$record" ] && [ -s "$record" ] || not_saved "the scan did not finish, so there is no record to save"
work="$(dirname "$record")"

# --- who: GitHub's OIDC token, exchanged for an Opteryx access token ------------------------
[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] && [ -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ] \
  || not_saved "the job has no OIDC token; give it \`permissions: id-token: write\`"
curl -sS --fail-with-body --retry 2 -o "$work/oidc.json" -G "$ACTIONS_ID_TOKEN_REQUEST_URL" \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" --data-urlencode "audience=$audience" \
  || not_saved "GitHub would not issue an OIDC token: $(reason "$work/oidc.json")"
subject="$(jq -r '.value // empty' "$work/oidc.json")"
[ -n "$subject" ] || not_saved "GitHub's OIDC response had no token"
echo "::add-mask::$subject"

curl -sS --fail-with-body --retry 2 -o "$work/token.json" -X POST "$token_url" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:jwt' \
  --data-urlencode "subject_token=$subject" \
  ${FIREBREAK_SAVE_AS:+--data-urlencode "client_id=$FIREBREAK_SAVE_AS"} \
  || not_saved "Opteryx refused this workflow's OIDC token ($(reason "$work/token.json")); register this repository or its organization as a federated credential on an Opteryx client, check any job_workflow_ref, ref or environment it pins, and if more than one client is bound, set save-as to the one to use"
access="$(jq -r '.access_token // empty' "$work/token.json")"
[ -n "$access" ] || not_saved "the token exchange returned no access token"
echo "::add-mask::$access"

# --- one upload: declared columns, appended (the dataset is created if it doesn't exist) -------
# upload DEST SCHEMA RECORD: on failure, abandons the contract, sets $why and returns 1.
upload() {
  local to="$1" schema="$2" file="$3" w c d
  IFS=. read -r w c d <<<"$to"
  why=""
  abandon() {
    [ -z "$contract_id" ] || curl -sS -o /dev/null -X DELETE -H "Authorization: Bearer $access" "$upload/v2/contracts/$contract_id" || true
    contract_id=""; why="$1"; return 1
  }
  jq -n --arg w "$w" --arg c "$c" --arg d "$d" --slurpfile cols "$schema" \
    '{target: {workspace: $w, collection: $c, dataset: $d},
      schema: {mode: "declared", columns: $cols[0]}, on_conflict: "append"}' > "$work/contract.json"
  head -c 1048576 "$file" > "$work/sample.ndjson"
  curl -sS --fail-with-body -o "$work/negotiated.json" -X POST "$upload/v2/contracts" \
    -H "Authorization: Bearer $access" \
    -F "contract=@$work/contract.json;type=application/json" \
    -F "sample=@$work/sample.ndjson;filename=record.ndjson;type=application/octet-stream" \
    || { abandon "the Upload API refused the contract: $(reason "$work/negotiated.json")"; return 1; }
  contract_id="$(jq -r '.contract_id // empty' "$work/negotiated.json")"
  [ -n "$contract_id" ] || { abandon "the Upload API returned no contract"; return 1; }
  local blocking state written snapshot key message
  blocking="$(jq -r '[.issues[]? | select(.severity == "blocking") | "\(.column // "-"): \(.detail // .code)"] | join("; ")' "$work/negotiated.json")"
  [ -z "$blocking" ] || { abandon "the Upload API would not take these columns: $blocking"; return 1; }
  state="$(jq -r '.state' "$work/negotiated.json")"
  [ "$state" = accepted ] || { abandon "the contract is $state, not accepted"; return 1; }

  curl -sS --fail-with-body -o "$work/written.json" -X POST "$upload/v2/contracts/$contract_id/data" \
    -H "Authorization: Bearer $access" -H "x-file-name: record.ndjson" \
    -H "Content-Type: application/octet-stream" --data-binary "@$file" \
    || { abandon "the Upload API refused the rows: $(reason "$work/written.json")"; return 1; }

  key="firebreak-$(printf '%s\n' "${GITHUB_REPOSITORY:-}" "${GITHUB_RUN_ID:-}" "${GITHUB_RUN_ATTEMPT:-}" \
    "${GITHUB_JOB:-}" "${GITHUB_ACTION:-}" "$FIREBREAK_TARGET" "$to" "$contract_id" | shasum -a 256 | cut -c1-32)"
  message="Firebreak: ${FIREBREAK_TARGET:-} at ${GITHUB_SHA:-unknown commit}${GITHUB_RUN_ID:+, ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/$GITHUB_RUN_ID}"
  curl -sS --fail-with-body --retry 2 -o "$work/committed.json" -X POST "$upload/v2/contracts/$contract_id/commit" \
    -H "Authorization: Bearer $access" -H "Idempotency-Key: $key" -H "Content-Type: application/json" \
    -d "$(jq -nc --arg m "$message" '{message: $m}')" \
    || { abandon "the Upload API would not commit the rows: $(reason "$work/committed.json")"; return 1; }
  written="$(jq -r '.rows_written // empty' "$work/committed.json")"
  snapshot="$(jq -r '.snapshot // empty | if type == "object" then (.id // .snapshot_id // tostring) else tostring end' "$work/committed.json")"
  contract_id=""
  [ "$written" = "$(wc -l < "$file" | tr -d ' ')" ] \
    || { why="the commit reports ${written:-no} rows written, not $(wc -l < "$file" | tr -d ' ')"; return 1; }
  echo "Firebreak: saved $(wc -l < "$file" | tr -d ' ') row(s) to $to${snapshot:+ (snapshot $snapshot)}" | tee -a "$summary"
}

# --- the scan's rows ---------------------------------------------------------------------------
upload "$dest" "$here/record-schema.json" "$record" || not_saved "$why"
echo "saved=true" >> "$outputs"

# --- the configuration checks' rows, beside the scans: COLLECTION.github_configuration ---------
# Only when branch-advice made them, once per job. A failure here is a warning; saved stays about the scan.
checks="${FIREBREAK_CHECKS_RECORD:-}"
if [ -n "$checks" ] && [ -s "$checks" ]; then
  checks_dest="$workspace.$collection.github_configuration"
  if [ "$dataset" = github_configuration ]; then
    echo "::warning title=Firebreak: checks not saved::Configuration checks not saved: save-to names $checks_dest itself, which is where they go. Save the scans to another dataset."
  elif ! upload "$checks_dest" "$here/github-configuration-schema.json" "$checks"; then
    echo "::warning title=Firebreak: checks not saved::Configuration checks not saved to $checks_dest: $why."
    { echo; echo "**Configuration checks not saved to \`$checks_dest\`:** $why."; } >> "$summary"
  fi
fi
