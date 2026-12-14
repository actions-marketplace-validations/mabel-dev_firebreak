#!/usr/bin/env bash
# Firebreak: scan a target with Grype, fetch the CVEs the chosen rules block, fail on any overlap.
#
# Environment:
#   FIREBREAK_TARGET       what Grype scans: docker:IMAGE, dir:PATH, sbom:FILE, registry:IMAGE ...
#   FIREBREAK_RULES        rule names from rules.json, separated by commas, spaces or newlines
#   FIREBREAK_SIGNALS_URL  the OData entity set of CVE records, one row per CVE
#   GRYPE                  path to the grype binary
#   FIREBREAK_WORK         scratch directory
#
# Fails closed: a failed query, an empty blocklist or a Grype error fails the step as surely as a
# blocked CVE does. Exit 1 means "blocked or broken"; the job summary says which.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
outputs="${GITHUB_OUTPUT:-/dev/null}"
work="${FIREBREAK_WORK:?}"
mkdir -p "$work"

fail() { echo "::error title=Firebreak::$*"; { echo "### Firebreak could not run"; echo; echo "$*"; } >> "$summary"; exit 1; }

[ -n "${FIREBREAK_TARGET:-}" ] || fail "the target input is empty"
names="$(printf '%s' "${FIREBREAK_RULES:-}" | tr ', \n\t' '\n\n\n\n' | sed '/^$/d' | jq -R . | jq -sc .)"
query="$(jq -c --argjson names "$names" -L "$here" -f "$here/filter.jq" "$root/rules.json" 2>&1)" \
  || fail "rules: ${query#jq: error (at *): }"

# --- the blocklist, every page --------------------------------------------------------------
origin="$(printf '%s' "$FIREBREAK_SIGNALS_URL" | sed -E 's#^(https?://[^/]+).*#\1#')"
: > "$work/pages.jsonl"
page=0
curl -sS --fail-with-body -G -o "$work/page.json" "$FIREBREAK_SIGNALS_URL" \
  --data-urlencode "\$filter=$(jq -r .filter <<<"$query")" \
  --data-urlencode "\$select=$(jq -r .select <<<"$query")" \
  --data-urlencode '$orderby=cve_id' \
  --data-urlencode '$top=100000' \
  || fail "the CVE signals query failed: $(head -c 300 "$work/page.json" 2>/dev/null)"
while :; do
  page=$((page + 1))
  jq -c '.value[]' "$work/page.json" >> "$work/pages.jsonl" || fail "the CVE signals response was not OData JSON"
  next="$(jq -r '."@odata.nextLink" // empty' "$work/page.json")"
  [ -z "$next" ] && break
  [ "$page" -lt 50 ] || fail "the CVE signals query was still paging after $page pages"
  case "$next" in http*) ;; *) next="$origin$next" ;; esac
  curl -sS --fail-with-body -o "$work/page.json" "$next" \
    || fail "the CVE signals query failed on page $((page + 1))"
done
jq -s . "$work/pages.jsonl" > "$work/signals.json"
blocklist_size="$(jq length "$work/signals.json")"
[ "$blocklist_size" -gt 0 ] || fail "the blocklist came back empty; refusing to pass a scan against nothing"

# --- the scan --------------------------------------------------------------------------------
if ! "${GRYPE:?}" "$FIREBREAK_TARGET" -o json > "$work/grype.json" 2> "$work/grype.log"; then
  grep -E 'ERROR|error' "$work/grype.log" | tail -5 >&2 || tail -5 "$work/grype.log" >&2
  fail "Grype could not scan $FIREBREAK_TARGET: $(grep -m1 -o 'ERROR.*' "$work/grype.log" || echo 'see the log above')"
fi
scanned="$(jq '.matches | length' "$work/grype.json")"

# --- the verdict -----------------------------------------------------------------------------
jq -c --slurpfile signals "$work/signals.json" --slurpfile rules "$root/rules.json" \
  --argjson names "$names" -L "$here" -f "$here/match.jq" "$work/grype.json" | jq -s . > "$work/blocked.json"
blocked="$(jq length "$work/blocked.json")"
rule_list="$(jq -r 'join(", ")' <<<"$names")"

echo "report=$work/blocked.json" >> "$outputs"
echo "blocked-count=$blocked" >> "$outputs"

# --- the record, for save-to ------------------------------------------------------------------
# Only when save-to is set, and never able to change the verdict: if it can't be built, the save
# step finds no record and says so.
if [ -n "${FIREBREAK_SAVE_TO:-}" ]; then
  ctx="$(jq -nc --arg scanned_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg target "$FIREBREAK_TARGET" \
    --arg repository "${GITHUB_REPOSITORY:-}" --arg commit_sha "${GITHUB_SHA:-}" --arg ref "${GITHUB_REF:-}" \
    --arg workflow "${GITHUB_WORKFLOW:-}" --arg run_id "${GITHUB_RUN_ID:-}" --arg run_attempt "${GITHUB_RUN_ATTEMPT:-}" \
    '$ARGS.named | with_entries(.value |= (if . == "" then null else . end))
     | .run_id |= (if . == null then null else tonumber end)
     | .run_attempt |= (if . == null then null else tonumber end)')" \
  && jq -c --slurpfile signals "$work/signals.json" --slurpfile rules "$root/rules.json" \
       --argjson names "$names" --argjson ctx "$ctx" -L "$here" -f "$here/record.jq" "$work/grype.json" \
       > "$work/record.ndjson" \
  && echo "record=$work/record.ndjson" >> "$outputs" \
  || echo "::warning title=Firebreak::could not build the scan's record for save-to"
fi

if [ "$blocked" -gt 0 ]; then
  {
    echo "### Firebreak: $blocked blocked finding(s) in \`$FIREBREAK_TARGET\`"
    echo
    echo "| CVE | Package | Version | Fixed in | Rule |"
    echo "| --- | --- | --- | --- | --- |"
    jq -r '.[] | "| \(.cves | join(", ")) | \(.package) | \(.version) | \(.fixed_in | join(", ") | if . == "" then "no fix listed" else . end) | \(.rules | join(", ")) |"' "$work/blocked.json"
    echo
    echo "Rules: $rule_list. Grype found $scanned vulnerabilities; $blocklist_size CVEs match the rules."
  } >> "$summary"
  jq -r '.[] | "::error title=Firebreak::\(.cves | join(", ")) in \(.package) \(.version) (\(.rules | join(", ")))\(if (.fixed_in | length) > 0 then "; fixed in \(.fixed_in | join(", "))" else "" end)"' "$work/blocked.json"
  exit 1
fi

echo "Firebreak: no blocked CVEs in $FIREBREAK_TARGET (rules: $rule_list; $scanned Grype findings checked against $blocklist_size CVEs)" \
  | tee -a "$summary"
