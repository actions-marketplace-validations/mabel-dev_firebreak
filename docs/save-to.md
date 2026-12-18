# Design note: `save-to`, saving each scan to an Opteryx dataset

Status: implemented on branch `save-to-opteryx`, not released. December 2026.

## Why

Firebreak's verdict lives only in the run log. Saving each scan to a dataset makes CI a data
source: the scans sit beside whatever else lives in that workspace (Optyk's assets, moves and
findings tables, for one) and can be queried, joined and charted. Examples: which images still
ship a KEV CVE, when a fix landed, which repositories have never been gated.

## What it must not do

- **Change the gate.** Off by default. When it's off, the only difference is that the gate script
  checks one empty variable. When it's on, the verdict is still the gate step's alone: the save
  is a separate step that always exits 0 and is also marked `continue-on-error`.
- **Hold a secret.** It authenticates with the job's GitHub OIDC token, exchanged for an Opteryx
  access token. Nothing is stored in the repository's secrets.
- **Fail silently.** A save that doesn't happen is a `::warning` annotation and a line in the job
  summary, both naming the reason and restating the verdict. The `saved` output is `false`.
  "Passed" never quietly means "passed, with no record".

## Shape

```
Install Grype → Firebreak (the gate) → Save to Opteryx
                  │ writes record.ndjson        if: !cancelled() && save-to != ''
                  │ when save-to is set         continue-on-error, always exits 0
```

- The gate (`lib/firebreak.sh`) builds the record with `lib/record.jq` after the scan, only when
  `save-to` is set, before it decides. If the record can't be built, that's a warning, and the
  save step later reports "no record". It can't fail the gate.
- The save step runs when the gate blocked too: a blocked build is the row that matters most.
  It doesn't run when the scan never finished (Grype or the CVE query failed). It still runs, but
  says there is nothing to save.

## The record

One row per Grype finding, blocked or not, so the table can answer "what else is in there?", not
only "what blocked?". Findings are judged exactly as the gate judges them: the same
`conditions.jq`, each finding under its own id and every related id. A GHSA and its CVE on the
same package and version are merged into one row, as in the gate's report. A scan with no findings
writes one row with null finding columns, so every scan leaves a record.

| Column | Type | |
| --- | --- | --- |
| `scanned_at` | TIMESTAMP | when the gate ran (UTC) |
| `target` | VARCHAR | the `target` input, e.g. `docker:my-app:abc123` |
| `verdict` | VARCHAR | `blocked` or `pass`, for the whole scan |
| `rules` | VARCHAR | the rules chosen, comma-separated |
| `repository`, `commit_sha`, `ref`, `workflow` | VARCHAR | from the GitHub context |
| `run_id`, `run_attempt` | INT64 | from the GitHub context |
| `vulnerability_id` | VARCHAR | Grype's id(s), comma-separated when a GHSA and CVE merged |
| `cve_id` | VARCHAR | the CVE: Grype's id when it is one, else the first related CVE |
| `package`, `version`, `package_type`, `location` | VARCHAR | the artifact |
| `severity` | VARCHAR | Grype's severity |
| `fixed_in` | VARCHAR | fixed versions, comma-separated; null when none is listed |
| `blocked` | BOOLEAN | whether any chosen rule blocks this finding |
| `blocked_by` | VARCHAR | the rule names that block it, comma-separated; null when not blocked |

Flat, scalar columns: they join on `cve_id` (to `public.security.nvd_vulnerabilities`, or to an
Optyk findings table) and on `target` without unnesting. The declaration is
`lib/record-schema.json`. Adding a column later is a schema change for every existing dataset,
so this set is the one to get right before v1.3.0.

## The calls

All sourced from Opteryx's docs ([OIDC guide](https://docs.opteryx.app/docs/guides/oidc-authentication),
[Upload API](https://docs.opteryx.app/docs/reference/api/upload-api)) and, for request bodies the
generated API page doesn't spell out, the `opteryx-upload` client and the upload service source.

1. `GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://authenticate.opteryx.app`, which returns the GitHub JWT.
2. `POST https://authenticate.opteryx.app/token`, an RFC 8693 token exchange
   (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
   `subject_token_type=urn:ietf:params:oauth:token-type:jwt`). It returns a 5-minute access
   token for the client the repository is bound to. Both tokens are masked in the log.
3. `POST https://upload.opteryx.app/v2/contracts`: multipart, with a `contract` part
   `{target, schema: {mode: "declared", columns}, on_conflict: "append"}` and the record (its
   first MB) as the `sample` part. A declared schema arrives `accepted`, so nothing is inferred.
   A missing dataset is created, and an existing one is appended to. Any `blocking` issue stops here.
4. `POST /v2/contracts/{id}/data`: the record as one NDJSON file.
5. `POST /v2/contracts/{id}/commit`, with an `Idempotency-Key` derived from the repository, run,
   attempt, job, step, target, dataset and contract. The call is retried twice, and a retry
   can't write a second snapshot. The step checks that `rows_written` equals the rows sent.

On any failure after step 3, the contract is abandoned (`DELETE`). Nothing written is visible
until commit, so there's nothing to clean up.

## Set-up a user does once

1. An Opteryx client to write as. A service account works:
   `POST https://authenticate.opteryx.app/service-accounts`.
2. A grant letting that client create or write the dataset. The collection must exist: an
   upload creates a dataset, never a collection.
3. A federated credential binding the repository's numeric id to that client:
   `POST /clients/{client_id}/federated-credentials` with `provider: github`. Pin
   `job_workflow_ref` for anything that grants write.
4. `permissions: id-token: write` on the job, and `save-to:` on the step.

## Choices

- **Bash and curl, not the `opteryx-upload` action or Python client.** Firebreak is Bash plus jq
  with no install step beyond Grype. The flow is five requests, and the client's value (sampling
  big Parquet, streaming, inference) doesn't apply to one small NDJSON file.
- **Declared, not `auto`.** `auto` would infer the types for a new dataset, and that has to be
  accepted. A declaration means the first and the thousandth scan agree, and an existing
  dataset whose types differ is caught at negotiation, before any data is sent.
- **A warning, not an error, on a failed save.** The verdict is the gate's, and a red error on a
  passing job reads as a failure. A team that needs the record can require it:
  `if: steps.firebreak.outputs.saved != 'true'` then fail.
- **No token or client-secret input.** OIDC is the only way in, so there is no secret to leak and
  no input to misuse. Runners without OIDC (other CI systems) are out of scope.

## Tests

- `test/test.sh`: unchanged rule plumbing.
- `test/save.sh`: `lib/save.sh` against `test/mock_opteryx.py`, a local mock of GitHub's OIDC
  endpoint, the token exchange and the Upload API. It checks the requests (audience, grant,
  contract body, file, idempotency key) and that every failure exits 0 with `saved=false`, the
  reason, and the verdict restated. It also checks that the record's columns match
  `record-schema.json` in every row.
- CI `action` job: a save with no `id-token` permission leaves a pass a pass, `saved=false`.
- CI `save` job: a real round trip, blocked and passing scans, both `saved=true`. It runs only
  where the repository variable `FIREBREAK_TEST_SAVE_TO` names a dataset and the repository is
  registered as a federated credential.

## Configuration checks

With `branch-advice` on (the default), the save step makes a second upload with the same token:
branch-advice's checks, one row per check, to `github_configuration` in the same collection as the scans. Its columns are
declared in `lib/checks-schema.json`, and they match Optyk's `config_checks` view (`check_id`,
`check_name`, `severity`, `passed`, `evidence`), plus `fix` and the repository and branch the checks
were run on. It's given once per job, because the checks are about the repository, not the target.
The checks are saved only after the scan saves. If they fail, that's a warning, and `saved` is still `true`.
