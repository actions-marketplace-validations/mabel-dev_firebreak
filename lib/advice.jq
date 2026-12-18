# Configuration checks: does the branch a pull request merges into make Firebreak's verdict stick?
#
# Input, as advice.sh gathers it:
#   branch       the branch checked (a pull request's base, else the default branch)
#   event        GITHUB_EVENT_NAME
#   job          {name, guessed}: the check name of the job running Firebreak, or null
#   branch_info  GET /repos/R/branches/B (any token with read access), or null if it failed
#   rules        GET /repos/R/rules/branches/B (rulesets; read access), or null if it failed
#   protection   GET /repos/R/branches/B/protection (classic protection; needs admin), or null
#
# Output: one row per check that applies, passed or not, in the shape of Optyk's config_checks:
#   {check_id, check_name, severity, passed, evidence, fix}
# passed is null when the check could not be made; fix is the advice, null when it passed.

def rule_types: [(.rules // [])[] | .type] | unique;

# Every required check name, from classic protection (both views of it) and from rulesets.
def required_checks:
  [ ((.branch_info.protection.required_status_checks, .protection.required_status_checks)
      | select(. != null) | (.contexts // [])[], ((.checks // [])[] | .context)),
    ((.rules // [])[] | select(.type == "required_status_checks")
      | (.parameters.required_status_checks // [])[] | .context) ]
  | unique;

def pr_events: ["pull_request", "pull_request_target", "merge_group"];
def list: if length == 0 then "none" else join(", ") end;

. as $in
| "`\(.branch)`" as $b
| (.branch_info == null and .rules == null) as $blind
| (.branch_info.protected == true) as $classic
| (if .branch_info == null then "unknown" elif $classic then "on" else "off" end) as $classic_s
| (if .rules == null then "unknown" else (rule_types | list) end) as $rules_s
| [
    # 1. The branch has some protection at all.
    { check_id: "branch_protected",
      check_name: "Branch has branch protection or a ruleset",
      severity: "high",
      passed: (if $blind then null else ($classic or (rule_types | length) > 0) end),
      evidence: "classic protection: \($classic_s); ruleset rules: \($rules_s)",
      fix: "\($b) has no branch protection and no rulesets: anyone with write access can push to it directly, past Firebreak. Add a ruleset for it." },

    # 2. Changes reach it through a pull request.
    ( (rule_types | index("pull_request")) as $pr_rule
      | ($in.protection.required_pull_request_reviews // null) as $pr_classic
      | { check_id: "pull_request_required",
          check_name: "Branch requires a pull request",
          severity: "high",
          passed: (if $pr_rule != null or $pr_classic != null then true
                   elif $blind then null
                   elif $in.protection != null or ($classic | not) then false
                   else null end),
          evidence: (if $pr_rule != null then "a ruleset requires a pull request"
                     elif $pr_classic != null then "classic protection requires a pull request"
                     elif $blind then "could not read the branch's protection or rulesets"
                     elif $in.protection != null or ($classic | not) then "no ruleset or classic protection requires a pull request"
                     else "classic protection is on; whether it requires a pull request is visible only to a token with Administration: read" end),
          fix: "\($b) does not require a pull request, so a change can be pushed to it without Firebreak checking it first. Require a pull request before merging." } ),

    # 3. On pull request runs: Firebreak's own check has to pass before merging.
    ( select((pr_events | index($in.event)) != null and $in.job != null)
      | (required_checks) as $required
      | { check_id: "firebreak_check_required",
          check_name: "Firebreak's check is required to merge",
          severity: "medium",
          passed: (if $blind then null else ($required | index($in.job.name)) != null end),
          evidence: "Firebreak's job: \($in.job.name)\(if $in.job.guessed then " (its job id)" else "" end); required checks: \($required | list)",
          fix: ("Firebreak's job `\($in.job.name)` is not a required status check on \($b), so a pull request can be merged while Firebreak is failing. Make `\($in.job.name)` a required check."
            + if $in.job.guessed then " (The name is the job's id; if the job sets a `name:`, require that instead. Give the job `actions: read` and Firebreak will find the exact name.)" else "" end) } )
  ]
| map(if .passed == true then .fix = null else . end)
