#!/usr/bin/env bash
# Offline checks of branch-advice: lib/advice.sh against a mock of the GitHub REST API. It must
# always exit 0, find the job's check name, advise once per job, and say so when it can't read.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../lib"
tmp="$(mktemp -d)"; trap 'rc=$?; kill "${mock:-}" 2>/dev/null && { wait "$mock" 2>/dev/null || true; }; rm -rf "$tmp"; exit $rc' EXIT
port=$((20000 + RANDOM % 20000))

# The mock answers GET paths from $tmp/api/<path>.json, and 403 for anything else (as GitHub does
# for the protection endpoint without admin, or the jobs endpoint without actions: read).
cat > "$tmp/mock.py" <<'EOF'
import http.server, os, sys
root = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = os.path.join(root, self.path.split("?")[0].strip("/") + ".json")
        body = open(path, "rb").read() if os.path.isfile(path) else b'{"message":"Resource not accessible by integration"}'
        self.send_response(200 if os.path.isfile(path) else 403)
        self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 "$tmp/mock.py" "$port" "$tmp/api" & mock=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done

api() { mkdir -p "$(dirname "$tmp/api/$1")"; printf '%s' "$2" > "$tmp/api/$1.json"; }
run() {
  rm -rf "$tmp/work"; : > "$tmp/summary"; : > "$tmp/outputs"
  env -i PATH="$PATH" HOME="$HOME" FIREBREAK_TOKEN=t FIREBREAK_WORK="$tmp/work" \
    FIREBREAK_SAVE_TO="${SAVE_TO:-}" GITHUB_OUTPUT="$tmp/outputs" GITHUB_SHA=abc GITHUB_REF=refs/pull/7/merge \
    GITHUB_API_URL="http://127.0.0.1:$port" GITHUB_REPOSITORY=o/r GITHUB_EVENT_NAME=pull_request \
    GITHUB_BASE_REF=main GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1 GITHUB_JOB=gate RUNNER_NAME=runner-7 \
    GITHUB_STEP_SUMMARY="$tmp/summary" bash "$lib/advice.sh" > "$tmp/stdout" 2>&1 \
    || { echo "advice.sh exited non-zero"; cat "$tmp/stdout"; exit 1; }
}
fail() { echo "$1"; echo "--- stdout"; cat "$tmp/stdout"; echo "--- summary"; cat "$tmp/summary"; exit 1; }

# Unprotected main: one notice, and the summary section.
api repos/o/r/branches/main '{"name":"main","protected":false}'
api repos/o/r/rules/branches/main '[]'
run
grep -q '^::notice title=Firebreak: configuration advice::main has no branch protection' "$tmp/stdout" || fail "unprotected: no notice"
grep -q '### Firebreak: configuration advice' "$tmp/summary" || fail "unprotected: no summary"

# A ruleset requiring a PR but not the check: the job's name comes from the jobs API by runner.
api repos/o/r/rules/branches/main '[{"type":"pull_request","parameters":{}}]'
api repos/o/r/actions/runs/42/attempts/1/jobs '{"jobs":[
  {"name":"build","status":"completed","runner_name":"runner-7"},
  {"name":"Firebreak (dir)","status":"in_progress","runner_name":"runner-7"},
  {"name":"other","status":"in_progress","runner_name":"runner-9"}]}'
run
grep -q 'job Firebreak (dir) is not a required status check on main' "$tmp/stdout" || fail "named job: no notice"
grep -q "job's id" "$tmp/summary" && fail "named job: says the name is a guess"
[ "$(grep -c '::notice' "$tmp/stdout")" = 1 ] || fail "named job: want exactly one notice"

# Requiring that check: nothing to say, no summary section.
api repos/o/r/rules/branches/main '[{"type":"pull_request"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Firebreak (dir)"}]}}]'
run
[ ! -s "$tmp/stdout" ] && [ ! -s "$tmp/summary" ] || fail "all set: expected silence"

# No actions: read: the job id stands in, with the caveat.
rm "$tmp/api/repos/o/r/actions/runs/42/attempts/1/jobs.json"
run
grep -q 'job gate is not a required status check' "$tmp/stdout" || fail "guessed job: no notice"
grep -q "The name is the job's id" "$tmp/summary" || fail "guessed job: no caveat"

# With save-to: one row per check, passed or not, in github-configuration-schema.json's columns, and its path as
# the step's record output. Without it, no record.
[ ! -s "$tmp/outputs" ] || fail "no save-to: a record"
SAVE_TO=acme.ci.firebreak run
record="$(sed -n 's/^record=//p' "$tmp/outputs")"
[ -s "$record" ] || fail "save-to: no record output"
[ "$(wc -l < "$record" | tr -d ' ')" = 3 ] || fail "save-to: want 3 rows, got $(cat "$record")"
jq -e -s --slurpfile cols "$lib/github-configuration-schema.json" 'all(.[]; keys == ($cols[0] | map(.name) | sort))' "$record" > /dev/null \
  || fail "save-to: record columns differ from github-configuration-schema.json"
jq -e -s '(map({(.check_id): .passed}) | add) == {branch_protected: true, pull_request_required: true, firebreak_check_required: false}
  and all(.[]; .repository == "o/r" and .branch == "main" and .run_id == 42 and .commit_sha == "abc")' "$record" > /dev/null \
  || fail "save-to: rows: $(cat "$record")"

# Once per job: a second run in the same job says nothing.
env -i PATH="$PATH" HOME="$HOME" FIREBREAK_TOKEN=t FIREBREAK_WORK="$tmp/work" GITHUB_REPOSITORY=o/r \
  GITHUB_API_URL="http://127.0.0.1:$port" GITHUB_BASE_REF=main GITHUB_STEP_SUMMARY="$tmp/summary2" \
  bash "$lib/advice.sh" > "$tmp/stdout2" 2>&1
[ ! -s "$tmp/stdout2" ] && [ ! -s "$tmp/summary2" ] || fail "second run: expected silence"

# Nothing readable: no notice, a note in the summary, exit 0.
rm -rf "$tmp/api/repos"
run
grep -q '::notice' "$tmp/stdout" && fail "unreadable: a notice"
grep -q "_Not checked: branch requires a pull request, because could not read" "$tmp/summary" || fail "unreadable: no note"

echo "firebreak advice: ok"
