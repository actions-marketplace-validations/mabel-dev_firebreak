#!/usr/bin/env bash
# Offline checks of the rule plumbing: filter.jq builds the OData query, match.jq judges findings.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../lib"; rules="$here/../rules.json"; fx="$here/fixtures"
check() { [ "$2" = "$3" ] || { printf '%s: got\n%s\nwant\n%s\n' "$1" "$2" "$3"; exit 1; }; }

# filter.jq: the kev rule becomes one OData comparison and selects only the columns it needs.
check "filter kev" "$(jq -c --argjson names '["kev"]' -L "$lib" -f "$lib/filter.jq" "$rules")" \
  '{"filter":"cisa_exploit_added ne null","select":"cisa_exploit_added,cve_id"}'

# filter.jq: unknown and empty rule lists are refused, naming what exists.
err="$(jq --argjson names '["kev","epss"]' -L "$lib" -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"unknown rule(s): epss; available: kev, kev-remote"*) ;; *) echo "filter unknown: $err"; exit 1 ;; esac
err="$(jq --argjson names '[]' -L "$lib" -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"no rules chosen"*) ;; *) echo "filter empty: $err"; exit 1 ;; esac

# filter.jq: other ops and literal types, for the rules that come later.
check "filter ops" "$(echo '{"a":{"column":"epss_score","op":"ge","value":0.5},"b":{"column":"x","op":"eq","value":"it'"'"'s"}}' \
  | jq -c --argjson names '["a","b"]' -L "$lib" -f "$lib/filter.jq")" \
  '{"filter":"epss_score ge 0.5 or x eq '"'"'it'"''"'s'"'"'","select":"cve_id,epss_score,x"}'

# filter.jq: kev-remote nests all/any groups in parentheses and selects every column it reads.
check "filter kev-remote" "$(jq -c --argjson names '["kev-remote"]' -L "$lib" -f "$lib/filter.jq" "$rules")" \
  '{"filter":"(cisa_exploit_added ne null and (cvss_v3_attack_vector eq '"'NETWORK'"' or cvss_v3_attack_vector eq null) and (cvss_v3_user_interaction eq '"'NONE'"' or cvss_v3_user_interaction eq null))","select":"cisa_exploit_added,cve_id,cvss_v3_attack_vector,cvss_v3_user_interaction"}'

# filter.jq: a malformed rule is refused before anything is fetched.
for bad in '{"r":{"column":"x","op":"like","value":1}}' '{"r":{"all":[]}}' '{"r":{"label":"no condition"}}'; do
  err="$(echo "$bad" | jq --argjson names '["r"]' -L "$lib" -f "$lib/filter.jq" 2>&1 || true)"
  case "$err" in *"rule r:"*) ;; *) echo "filter malformed $bad: $err"; exit 1 ;; esac
done

# match.jq, kev: a GHSA blocked through its related CVE and the same CVE reported directly collapse
# to one finding with both fix versions; a KEV CVE needing user interaction is blocked; a KEV CVE
# with no CVSS v3 score is blocked; a non-KEV CVE and a CVE with no row pass.
match() { jq -c --slurpfile signals "$fx/signals.json" --slurpfile rules "$rules" --argjson names "$1" \
  -L "$lib" -f "$lib/match.jq" "$fx/grype.json" | jq -r '"\(.cves | join(",")) \(.package) \(.version) [\(.fixed_in | join(","))] \(.rules | join(","))"'; }
check "match kev" "$(match '["kev"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV
CVE-2023-4863 libwebp 1.3.1 [1.3.2] CISA KEV
CVE-2099-0001 unknown 0.1 [] CISA KEV"

# match.jq, kev-remote: the same, less the KEV CVE that needs user interaction (libwebp).
check "match kev-remote" "$(match '["kev-remote"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV (network; no user interaction)
CVE-2099-0001 unknown 0.1 [] CISA KEV (network; no user interaction)"

# match.jq, both rules: a finding is listed once, with every rule that blocks it.
check "match both" "$(match '["kev","kev-remote"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV,CISA KEV (network; no user interaction)
CVE-2023-4863 libwebp 1.3.1 [1.3.2] CISA KEV
CVE-2099-0001 unknown 0.1 [] CISA KEV,CISA KEV (network; no user interaction)"

# match.jq: a scan with no matches blocks nothing.
check "match empty" "$(echo '{"matches": []}' | jq -c --slurpfile signals "$fx/signals.json" \
  --slurpfile rules "$rules" --argjson names '["kev"]' -L "$lib" -f "$lib/match.jq")" ""

# advice.jq: one row per configuration check, passed or not. adv INPUT prints check_id=passed.
adv() { jq -c -L "$lib" -f "$lib/advice.jq" <<<"$1" | jq -r '.[] | "\(.check_id)=\(.passed)"' | paste -sd' ' -; }
base='{"branch":"main","event":"pull_request","job":{"name":"firebreak","guessed":false}'
check "advice unreadable" "$(adv "$base"',"branch_info":null,"rules":null,"protection":null}')" \
  "branch_protected=null pull_request_required=null firebreak_check_required=null"
check "advice unprotected" "$(adv "$base"',"branch_info":{"protected":false},"rules":[],"protection":null}')" \
  "branch_protected=false pull_request_required=false firebreak_check_required=false"
check "advice ruleset ok" "$(adv "$base"',"branch_info":{"protected":false},"rules":[{"type":"pull_request"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"firebreak"}]}}],"protection":null}')" \
  "branch_protected=true pull_request_required=true firebreak_check_required=true"
check "advice ruleset bare" "$(adv "$base"',"branch_info":{"protected":false},"rules":[{"type":"deletion"}],"protection":null}')" \
  "branch_protected=true pull_request_required=false firebreak_check_required=false"
# Classic protection, seen without admin: the check is read from the branch, the PR setting can't be.
check "advice classic unreadable" "$(adv "$base"',"branch_info":{"protected":true,"protection":{"required_status_checks":{"contexts":["firebreak"],"checks":[]}}},"rules":[],"protection":null}')" \
  "branch_protected=true pull_request_required=null firebreak_check_required=true"
# Classic protection, read with admin.
check "advice classic admin, no PR" "$(adv "$base"',"branch_info":{"protected":true},"rules":[],"protection":{"required_status_checks":{"contexts":[],"checks":[{"context":"firebreak"}]}}}')" \
  "branch_protected=true pull_request_required=false firebreak_check_required=true"
check "advice classic admin, PR" "$(adv "$base"',"branch_info":{"protected":true},"rules":[],"protection":{"required_pull_request_reviews":{},"required_status_checks":{"contexts":["firebreak"]}}}')" \
  "branch_protected=true pull_request_required=true firebreak_check_required=true"
# The required-check row is for pull request runs only.
check "advice push" "$(adv '{"branch":"main","event":"push","job":{"name":"x","guessed":false},"branch_info":{"protected":true},"rules":[{"type":"pull_request"}],"protection":null}')" \
  "branch_protected=true pull_request_required=true"
# A passed check carries no fix; a failed one does; a guessed job name says so.
out="$(jq -c -L "$lib" -f "$lib/advice.jq" <<<'{"branch":"main","event":"pull_request","job":{"name":"x","guessed":true},"branch_info":{"protected":true},"rules":[{"type":"pull_request"}],"protection":null}')"
jq -e 'all(.[]; (.passed == true) == (.fix == null))' <<<"$out" > /dev/null || { echo "advice fix: $out"; exit 1; }
jq -e '.[] | select(.check_id == "firebreak_check_required") | (.fix | contains("job'"'"'s id")) and (.evidence | contains("(its job id)"))' <<<"$out" > /dev/null \
  || { echo "advice guessed: $out"; exit 1; }
# Every row has exactly github-configuration-schema.json's check columns.
jq -e --slurpfile cols "$lib/github-configuration-schema.json" 'all(.[]; (keys | sort) == ["check_id","check_name","evidence","fix","passed","severity"])' <<<"$out" > /dev/null

echo "firebreak rules: ok"
