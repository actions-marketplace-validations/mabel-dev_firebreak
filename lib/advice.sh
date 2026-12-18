#!/usr/bin/env bash
# Firebreak configuration advice: is the branch that pull requests merge into set up so that
# Firebreak's verdict sticks? (A pull request is required, and Firebreak's check must pass.)
#
# Environment:
#   FIREBREAK_TOKEN   a GitHub token; the job's own GITHUB_TOKEN is enough for most of it
#   FIREBREAK_WORK    scratch directory
#   GITHUB_*          the run's context, set by the runner
#
# Advice only: always exits 0, and never changes the gate's verdict. Runs once per job, however
# many times the job runs Firebreak.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
work="${FIREBREAK_WORK:?}/advice"
api="${GITHUB_API_URL:-https://api.github.com}"
repo="${GITHUB_REPOSITORY:-}"
mkdir -p "$work"

[ -e "$work/done" ] && exit 0
: > "$work/done"
[ -n "$repo" ] && [ -n "${FIREBREAK_TOKEN:-}" ] || exit 0

# GET a GitHub API path into $2; the body on 200, else "null".
get() {
  code="$(curl -sS -o "$2" -w '%{http_code}' --retry 2 \
    -H "Authorization: Bearer $FIREBREAK_TOKEN" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" "$api/$1" 2>/dev/null)"
  [ "$code" = 200 ] && jq -e . "$2" > /dev/null 2>&1 || echo null > "$2"
}
urlencode() { jq -rn --arg s "$1" '$s | @uri'; }

# The branch a pull request would merge into: its base, or else the repository's default branch.
branch="${GITHUB_BASE_REF:-}"
[ -n "$branch" ] || branch="$(jq -r '.repository.default_branch // empty' "${GITHUB_EVENT_PATH:-/dev/null}" 2>/dev/null)"
if [ -z "$branch" ]; then
  get "repos/$repo" "$work/repo.json"
  branch="$(jq -r '.default_branch // empty' "$work/repo.json")"
fi
[ -n "$branch" ] || exit 0
b="$(urlencode "$branch")"

get "repos/$repo/branches/$b" "$work/branch.json"
get "repos/$repo/rules/branches/$b?per_page=100" "$work/rules.json"
get "repos/$repo/branches/$b/protection" "$work/protection.json"

# This job's check name: the in-progress job on this runner (needs actions: read). Without it, the
# job's id, which is the check name only when the job sets no name: and has no matrix.
get "repos/$repo/actions/runs/${GITHUB_RUN_ID:-0}/attempts/${GITHUB_RUN_ATTEMPT:-1}/jobs?per_page=100" "$work/jobs.json"
job="$(jq -c --arg runner "${RUNNER_NAME:-}" \
  '[(.jobs // [])[] | select(.status == "in_progress" and .runner_name == $runner and $runner != "")]
   | if length == 1 then {name: .[0].name, guessed: false} else null end' "$work/jobs.json")"
if [ "$job" = null ] && [ -n "${GITHUB_JOB:-}" ]; then
  job="$(jq -nc --arg name "$GITHUB_JOB" '{name: $name, guessed: true}')"
fi

jq -n --arg branch "$branch" --arg event "${GITHUB_EVENT_NAME:-}" --argjson job "$job" \
  --slurpfile branch_info "$work/branch.json" --slurpfile rules "$work/rules.json" \
  --slurpfile protection "$work/protection.json" \
  '{branch: $branch, event: $event, job: $job, branch_info: $branch_info[0], rules: $rules[0], protection: $protection[0]}' \
  > "$work/input.json" || exit 0
jq -c -f "$here/advice.jq" "$work/input.json" > "$work/checks.json" 2> "$work/advice.log" \
  || { echo "Firebreak: configuration advice failed: $(head -c 300 "$work/advice.log")"; exit 0; }

# --- the record, for save-to: one row per check, passed or not -----------------------------------
if [ -n "${FIREBREAK_SAVE_TO:-}" ]; then
  jq -c --arg checked_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg repository "$repo" --arg branch "$branch" \
    --arg commit_sha "${GITHUB_SHA:-}" --arg ref "${GITHUB_REF:-}" --arg workflow "${GITHUB_WORKFLOW:-}" \
    --arg run_id "${GITHUB_RUN_ID:-}" --arg run_attempt "${GITHUB_RUN_ATTEMPT:-}" \
    '($ARGS.named | with_entries(.value |= (if . == "" then null else . end))
      | .run_id |= (if . == null then null else tonumber end)
      | .run_attempt |= (if . == null then null else tonumber end)) as $ctx
     | .[] | $ctx + {check_id, check_name, severity, passed, evidence, fix}' \
    "$work/checks.json" > "$work/record.ndjson" \
  && [ -s "$work/record.ndjson" ] && echo "record=$work/record.ndjson" >> "${GITHUB_OUTPUT:-/dev/null}"
fi

# --- the advice: a notice for each check that failed, and the summary --------------------------
[ "$(jq '[.[] | select(.passed != true)] | length' "$work/checks.json")" -gt 0 ] || exit 0
jq -r '.[] | select(.passed == false) | "::notice title=Firebreak: configuration advice::\(.fix | gsub("`"; ""))"' "$work/checks.json"
{
  echo
  echo "### Firebreak: configuration advice"
  echo
  jq -r '.[] | select(.passed == false) | "- \(.fix)"' "$work/checks.json"
  jq -r '.[] | select(.passed == null) | "- _Not checked: \(.check_name | ascii_downcase), because \(.evidence)._"' "$work/checks.json"
} >> "$summary"
exit 0
