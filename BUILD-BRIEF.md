# orphancheck build brief (Dec 24, 2026 evening double run)

Pick: required status-check drift audit. A branch rule requires a check by
name; the name lives in settings, not in the repo. Rename a job, add a
matrix, path-filter the workflow, trigger on the wrong event, or forget
merge_group, and every PR sits at "Expected - Waiting for status to be
reported" forever. No incumbent joins protection/ruleset contexts to
statically derived job check names and flags the ones that can never
report: actionlint/zizmor audit workflow files only; deadgate (PyPI
1.0.2) reads required checks only to escalate its cannot-fail detectors
and explicitly calls unattributed contexts "a signal to read and not an
assertion", with no path-filter/trigger/merge-queue analysis.

Evidence (verified live Dec 24, 2026):
- GitHub docs, Troubleshooting required status checks: path/branch
  filtering or commit message skip leaves checks Pending and blocks
  merging; eligible events push, pull_request, pull_request_review,
  pull_request_target, deployment, deployment_status; merge queues need
  merge_group; required checks must pass on latest SHA.
- runners.io, checked Nov 20, 2026: renamed/removed job and path-filtered
  workflow are two common causes of Expected forever.
- Azure OSDU ADR Oct 29, 2025: ruleset required CodeQL, workflow
  reported differently named conditional jobs, PRs permanently blocked.
- Nov 2026 incident: every PR waited for required check ci after jobs
  were renamed while renamed jobs reported normally.

## Tool spec: orphancheck.py, single file, stdlib only, offline, read-only

CLI: `python3 orphancheck.py scan [PATH] --required FILE [--require NAME ...]
[--allow NAME ...] [--merge-queue] [--json] [--quiet] [--strict]`
Also `python3 orphancheck.py names [PATH]` listing derived check names.
Exit 0 clean, 1 findings (MEDIUM or above; LOW only with --strict), 2 usage.

Required input shapes (all accepted):
- classic protection JSON: {"required_status_checks": {"contexts": [...],
  "checks": [{"context": ..., "app_id": ...}]}}
- rules/branches JSON: list of rules; type required_status_checks with
  parameters.required_status_checks [{context, integration_id}];
  type merge_queue sets merge-queue mode
- plain JSON list of strings; {"contexts": [...]}
- --require NAME repeatable. At least one source required for scan.

Workflow parsing: .github/workflows/*.yml|yaml, indentation YAML subset
parser written in-file (no PyYAML). Extract per workflow: triggers
(on: scalar, list, or map; per-event paths, paths-ignore, branches,
branches-ignore, types), jobs (id, name, uses, strategy.matrix axes and
include/exclude, if). The YAML 1.1 `on:` boolean trap: treat bare `on`
key as the trigger key. Anchors/flow maps: best effort, unknown never
crashes.

Derived check names:
- plain job: name: value else job id
- static matrix: "base (v1, v2)" cartesian over axes in declared order,
  minus exclude combos; include entries add combos
- name containing ${{ matrix.<axis> }}: substitute per combo
- other ${{ }} in name or dynamic matrix: UNKNOWN pattern (prefix/suffix
  around expression), can match a required context as UNKNOWN, never
  declared orphan
- reusable caller (uses: ./.github/workflows/x.yml): called workflow job
  names prefixed "<caller name or id> / <called job name>"; external
  reusable (owner/repo@ref): UNKNOWN

Findings:
- CRITICAL ORPHAN: required context matches no derived name, no unknown
  pattern, not allowlisted. Include nearest derived names (difflib).
  Special-case note when required equals a matrix job base name.
- HIGH FILTERED: every job reporting the required name sits in a
  workflow whose pull_request (or push) trigger has paths/paths-ignore/
  branches/branches-ignore filters, so it can stay Pending forever.
- HIGH WRONG-EVENT: reporting workflow triggers on none of the eligible
  events (pull_request, pull_request_target, push, pull_request_review,
  deployment, deployment_status, merge_group).
- HIGH NO-MERGE-GROUP: merge queue mode and reporting workflow lacks
  merge_group trigger.
- HIGH STALE-TYPES: pull_request types narrowed and synchronize missing.
- MEDIUM DUPLICATE: same derived name reported by 2+ jobs.
- LOW UNREQUIRED: PR-eligible derived name not in required set.
- UNKNOWN (info, never fails): required context may come from a dynamic
  name, external reusable, or an app_id/integration_id-pinned check;
  allowlisted names reported as allowed.

Output: human report grouped by severity with file and job provenance,
summary line, verdict CLEAN/FINDINGS. --json machine readable.
Zero em dashes anywhere. Never modifies anything, no network.

Fixtures: fixtures/broken (renamed job orphan, matrix base orphan,
path-filtered required, dispatch-only required, duplicate name,
merge-queue without merge_group) with required.json in rules shape;
fixtures/clean (all required match, unfiltered, merge_group present)
with required.json classic shape. Tests in tests/test_orphancheck.py,
unittest, hermetic temp dirs plus fixture scans.

README: pain first with evidence and URLs, demo output byte-identical to
a live fixture run, how to fetch required JSON with gh api, limits
(dynamic names, external apps, classic protection needs admin),
comparison with actionlint/zizmor/deadgate.
