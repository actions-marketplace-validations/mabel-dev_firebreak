# Grype JSON in; out: the scan's record, one NDJSON row per finding, for save-to.
#   $signals[0]: array of CVE rows (cve_id plus the rule columns)
#   $rules[0]:   rules.json
#   $names:      the chosen rule names
#   $ctx:        {scanned_at, target, repository, commit_sha, ref, workflow, run_id, run_attempt}
# Every finding Grype reports is a row, blocked or not, judged exactly as match.jq judges it
# (its own id and every related id, against conditions.jq). A GHSA and the CVE it refers to,
# on the same package and version, are one finding, as in the gate's report. A scan with no
# findings writes one row whose finding columns are null, so every scan leaves a record.
# Every row carries every column, null where there is no value: the dataset's columns are
# declared (lib/record-schema.json) and a key missing from a row would be a missing column.
# Run with -L pointing at this directory.
include "conditions";

def csv: if length == 0 then null else join(",") end;

($signals[0] | INDEX(.cve_id)) as $by_cve
| [$names[] as $n | $rules[0][$n] + {name: $n}] as $chosen
| [ .matches[]
    | . as $m
    | ([$m.vulnerability.id] + [$m.relatedVulnerabilities[]?.id] | unique) as $ids
    | ([$m.vulnerability.id | select(startswith("CVE-"))] + [$ids[] | select(startswith("CVE-"))])[0] as $cve
    | [ $ids[] as $id | ($by_cve[$id] // empty) as $row
        | $chosen[] | select(holds($row)) | .name ] as $hits
    | {
        vulnerability_id: $m.vulnerability.id,
        cve_id: $cve,
        package: $m.artifact.name,
        version: $m.artifact.version,
        package_type: $m.artifact.type,
        location: ($m.artifact.locations[0].path // null),
        severity: ($m.vulnerability.severity // null),
        fixed_in: ($m.vulnerability.fix.versions // []),
        blocked_by: $hits
      }
  ]
| group_by([.cve_id // .vulnerability_id, .package, .version])
| map(.[0] + {
    vulnerability_id: (map(.vulnerability_id) | unique | join(",")),
    severity: (map(.severity // empty) | unique | csv),
    fixed_in: (map(.fixed_in[]) | unique | csv),
    blocked_by: (map(.blocked_by[]) | unique)
  }
  | .blocked = (.blocked_by | length > 0)
  | .blocked_by |= csv) as $findings
| (if any($findings[]; .blocked) then "blocked" else "pass" end) as $verdict
| ($ctx + {verdict: $verdict, rules: ($names | join(","))}) as $scan
| if ($findings | length) == 0 then
    [$scan + {vulnerability_id: null, cve_id: null, package: null, version: null, package_type: null,
              location: null, severity: null, fixed_in: null, blocked: false, blocked_by: null}]
  else [$findings[] | $scan + .] end
| .[]
