# Firebreak

Stop a build when it would ship a vulnerability that attackers are already exploiting.

Most scanners list every CVE they find, and a list of hundreds gets ignored. Firebreak fails the
step only for the CVEs that CISA has confirmed are exploited in the wild: the
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(KEV), about 1,800 of the more than 440,000 CVEs in NVD. Everything else passes.

```yaml
      - name: Firebreak
        uses: mabel-dev/firebreak@v1.2.0
        with:
          target: dir:.
```

No token, no account, no API key. (Saving scans to Opteryx is optional and needs an account; see [below](#saving-scans-to-opteryx).)

## How it works

1. [Grype](https://github.com/anchore/grype) scans your target and lists every known
   vulnerability in it.
2. Firebreak fetches the CVEs the rules block from a public copy of NVD
   (`public.security.nvd_vulnerabilities` on [Opteryx](https://opteryx.app)), over OData with no
   sign-in.
3. Every Grype finding is checked under its own id and each related id, so a GitHub advisory
   (`GHSA-…`) is judged by the CVE it refers to.
4. If any finding is blocked, the step fails, each blocked finding becomes an error annotation,
   and the job summary lists them with the versions that fix them:

   | CVE | Package | Version | Fixed in | Rule |
   | --- | --- | --- | --- | --- |
   | CVE-2021-44228 | log4j-core | 2.14.1 | 2.15.0 | CISA KEV |
   | CVE-2021-45046 | log4j-core | 2.14.1 | 2.16.0 | CISA KEV |

   That is the summary for [`test/fixtures/vulnerable`](test/fixtures/vulnerable), a `pom.xml`
   on log4j-core 2.14.1 (Log4Shell). Grype finds 8 vulnerabilities in it; 2 are in KEV. The
   [patched fixture](test/fixtures/patched), on 2.24.3, still has 5 Grype findings, none in KEV,
   so it passes.

**It fails closed.** If the CVE data can't be fetched or comes back empty, or Grype can't scan
the target, the step fails and the job summary says why. A broken gate never waves a build
through.

## What it can scan

`target` takes Grype's source syntax:

| `target` | Scans |
| --- | --- |
| `dir:.` | a source tree: lockfiles and manifests such as `package-lock.json`, `requirements.txt`, `go.mod`, `pom.xml` |
| `docker:IMAGE:TAG` | an image in the runner's Docker daemon, such as one you just built |
| `registry:IMAGE:TAG` | an image pulled straight from a registry |
| `sbom:FILE` | a CycloneDX or SPDX SBOM |

## Examples

### Gate an image between build and push

An image that carries a blocked CVE never reaches the registry.

```yaml
name: deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build
        run: docker build -t "my-app:${GITHUB_SHA}" .

      - name: Firebreak
        uses: mabel-dev/firebreak@v1.2.0
        with:
          target: docker:my-app:${{ github.sha }}

      - name: Push
        run: docker push "my-app:${GITHUB_SHA}"
```

### Check a pull request's dependencies

```yaml
name: firebreak

on: pull_request

permissions:
  contents: read

jobs:
  firebreak:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mabel-dev/firebreak@v1.2.0
        with:
          target: dir:.
```

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `target` | (required) | What to scan; see above. |
| `rules` | `kev` | Which rules block, separated by commas. An unknown rule name fails the step. |
| `signals-url` | Opteryx's public NVD table | The OData entity set the CVE records are read from, one row per CVE. |
| `save-to` | (off) | Save each scan to an Opteryx dataset, as `WORKSPACE.COLLECTION.DATASET`; see [Saving scans](#saving-scans-to-opteryx). |
| `branch-advice` | `true` | Add [configuration advice](#configuration-advice) on the branch pull requests merge into. `false` turns it off. |
| `github-token` | the job's token | The token `branch-advice` reads the repository's settings with. |

### Rules

| Rule | Blocks a CVE when |
| --- | --- |
| `kev` | it is listed in CISA's Known Exploited Vulnerabilities catalog (1,815 CVEs in December 2026) |
| `kev-remote` | it is in KEV, and its CVSS v3 score says an attacker can reach it over the network with no user interaction (1,061 of those 1,815). A KEV CVE with no CVSS v3 score is blocked too. |

`kev-remote` is the narrower gate: it lets through KEV CVEs that need local access, physical
access or a user to click something. Choose it with `rules: kev-remote`:

```yaml
      - uses: mabel-dev/firebreak@v1.2.0
        with:
          target: docker:my-app:${{ github.sha }}
          rules: kev-remote
```

Rules are declared in [`rules.json`](rules.json): each is a comparison on one column of the NVD
table, or an `all` / `any` group of them. The same declaration builds the query and judges the
findings, so the two can't disagree. The table also carries CVSS scores and vectors, CISA's SSVC exploitation
status and whether NVD lists an exploit reference, which is where further rules will come from.

## Outputs

| Output | Meaning |
| --- | --- |
| `blocked-count` | The number of blocked findings; `0` when the step passes. |
| `report` | Path to a JSON array of the blocked findings, each with `cves`, `rules`, `id`, `package`, `version`, `type`, `fixed_in` and `location`. |
| `saved` | With `save-to`: `true` if the scan's rows were committed, `false` if not. Empty without `save-to`. |

## Saving scans to Opteryx

Optional, and off unless you set `save-to`. Not in a release yet: use `@main` until the next one. With it, every scan becomes rows in an
[Opteryx](https://opteryx.app) dataset: one row per finding, blocked or not, with the image or
target, package, version, fixed-in versions, CVE, whether it was blocked and by which rule, and the
repository, commit and run. Blocked scans are saved too. A scan with no findings writes one row
with empty finding columns, so every scan leaves a record.

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write    # Firebreak signs in to Opteryx with the job's OIDC token
    steps:
      - uses: actions/checkout@v4
      - run: docker build -t "my-app:${GITHUB_SHA}" .
      - uses: mabel-dev/firebreak@main
        with:
          target: docker:my-app:${{ github.sha }}
          save-to: acme.security.firebreak_scans
```

**No secret.** Firebreak exchanges the job's GitHub OIDC token for an Opteryx access token
([credential-less authentication](https://docs.opteryx.app/docs/guides/oidc-authentication)).
Set up once:

1. Pick or create the Opteryx client that writes the rows, such as a service account.
2. Grant it permission to create or write the dataset. The collection (`acme.security` above)
   must already exist: an upload creates datasets, not collections.
3. Register your repository against that client as a federated credential, with provider
   `github`, the repository's numeric id (`gh api repos/OWNER/NAME --jq .id`) and, since it
   grants write, `job_workflow_ref` pinned to the workflow file and branch.
4. Give the job `permissions: id-token: write`.

**With an Optyk workspace**, steps 1 and 2 are done for you. The workspace has a CI account,
`<workspace>_ci`, that already may write `<workspace>.ci.firebreak` and
`<workspace>.ci.github_configuration`. Register your repository on that account (step 3), and use:

```yaml
        with:
          save-to: <workspace>.ci.firebreak
          save-as: <workspace>_ci
```

The scans then appear in Optyk, and the [configuration checks](#configuration-advice) appear among
its recommendations.

**The gate doesn't depend on it.** The save runs after the verdict, in its own step, and never
changes it. If the save fails (no OIDC permission, no binding, no grant, the service down), the
step still passes or fails exactly as it would have, a warning annotation and the job summary say
why the rows weren't saved, and `saved` is `false`. To require the record, fail on it:

```yaml
      - uses: mabel-dev/firebreak@main
        id: firebreak
        with:
          target: dir:.
          save-to: acme.security.firebreak_scans
      - if: ${{ !cancelled() && steps.firebreak.outputs.saved != 'true' }}
        run: |
          echo "::error::Firebreak's scan was not saved"
          exit 1
```

The dataset is created on the first save and appended to after that. Its columns are declared in
[`lib/record-schema.json`](lib/record-schema.json):

| Column | Type | |
| --- | --- | --- |
| `scanned_at` | TIMESTAMP | when the scan ran (UTC) |
| `target` | VARCHAR | what was scanned, as given in `target` |
| `verdict` | VARCHAR | `blocked` or `pass`, for the whole scan |
| `rules` | VARCHAR | the rules chosen, comma-separated |
| `repository`, `commit_sha`, `ref`, `workflow` | VARCHAR | the run's GitHub context |
| `run_id`, `run_attempt` | INT64 | the run's GitHub context |
| `vulnerability_id` | VARCHAR | Grype's id; a GHSA and its CVE merge into one row, both listed |
| `cve_id` | VARCHAR | the CVE |
| `package`, `version`, `package_type`, `location` | VARCHAR | the affected package |
| `severity` | VARCHAR | Grype's severity |
| `fixed_in` | VARCHAR | the versions that fix it, comma-separated; empty when none is listed |
| `blocked` | BOOLEAN | whether a chosen rule blocks it |
| `blocked_by` | VARCHAR | which rules block it, comma-separated |

The [design note](docs/save-to.md) covers the requests it makes and why.

## Configuration advice

A gate only holds if its verdict has to be respected. So Firebreak also checks the branch that pull requests
merge into (the pull request's base, or else the default branch), and adds advice to the job
summary, with a notice annotation for each item, when:

- the branch has no branch protection and no rulesets, so anyone with write access can push
  straight to it;
- the branch does not require a pull request before merging;
- on a pull request run, Firebreak's job is not a required status check, so the pull request can
  be merged while Firebreak is failing.

With [`save-to`](#saving-scans-to-opteryx), the checks are also saved, one row per check, passed or not, to the dataset
`github_configuration` in the same collection as the scans (`acme.security.github_configuration` for
`save-to: acme.security.firebreak_scans`). That's where Optyk reads its recommendations from. The rows have the shape
of Optyk's own configuration checks:

| Column | Type | |
| --- | --- | --- |
| `checked_at` | TIMESTAMP | when the check ran (UTC) |
| `repository`, `branch` | VARCHAR | what was checked |
| `commit_sha`, `ref`, `workflow` | VARCHAR | the run's GitHub context |
| `run_id`, `run_attempt` | INT64 | the run's GitHub context |
| `check_id` | VARCHAR | `branch_protected`, `pull_request_required` or `firebreak_check_required` (pull request runs only) |
| `check_name` | VARCHAR | what the check asks, in words |
| `severity` | VARCHAR | `high` or `medium` |
| `passed` | BOOLEAN | null when it couldn't be checked |
| `evidence` | VARCHAR | what Firebreak saw |
| `fix` | VARCHAR | the advice; null when the check passed |

If the checks can't be saved, that's a warning. The `saved` output still reports only the scan.

This is advice only: it never fails the step or changes the verdict. It runs once per job, however
many times the job uses Firebreak. If the settings can't be read, the summary says so and nothing
else happens. Turn it off with `branch-advice: false`.

The job's own token is enough for nearly all of it. Rulesets and the required checks of classic
branch protection are visible to any token that can read the repository. Two things need more:

| To see | The job needs |
| --- | --- |
| whether classic branch protection requires a pull request | a token with Administration: read, as `github-token` (the job's own token can never have it; rulesets don't need it) |
| the job's exact check name, as GitHub shows it | `permissions: actions: read`. Without it, Firebreak uses the job's id, which is the check name only when the job sets no `name:` and has no matrix, and the advice says so. |

## Runners

Linux (x64 and Arm64) and macOS runners. Scanning a `docker:` image needs a Docker daemon on the
runner. Windows runners are not supported; the step fails and says so.

## The data

The table holds one row per CVE from NVD, including the CISA KEV fields NVD carries: `kev` blocks a
CVE when `cisa_exploit_added` is set, which flags the same CVEs as CISA's own catalog.
Opteryx publishes it as public, anonymous data, so you can query the same table yourself. For
example, every KEV CVE:

```sh
curl -G https://odata.opteryx.app/api/v4/public/security/nvd_vulnerabilities \
  --data-urlencode '$filter=cisa_exploit_added ne null' \
  --data-urlencode '$select=cve_id,cisa_exploit_added,cisa_vulnerability_name'
```

The response comes in pages of 100; follow `@odata.nextLink`, or set `$top` (up to 100,000).

## Credits

Scanning is done by [Grype](https://github.com/anchore/grype) from Anchore, Apache-2.0. Firebreak
downloads a pinned Grype release at run time and checks it against its published SHA-256; Grype
then downloads its own vulnerability database.

## License

Apache-2.0; see [LICENSE](LICENSE).
