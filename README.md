# orphancheck

Find required status checks that can never report, before every PR in your repo sits at "Expected" forever.

orphancheck joins the check names your branch protection or ruleset requires to the check names your workflow files can actually produce, and flags every required name that will never show up. One Python file, standard library only, offline, read-only.

## The pain

A required status check is a name stored in repository settings. The workflow that is supposed to report it lives in the repo. Nothing ties the two together. Change either side and GitHub does not complain: the PR just shows "Expected - Waiting for status to be reported" and never merges.

The usual ways to get there:

- **Rename.** You rename a job (or its `name:`), the old name is still required, nothing reports it.
- **Matrix.** You add a `strategy.matrix` to a job. It now reports `test (ubuntu-latest)`, `test (macos-latest)`, and never plain `test`.
- **Path filter.** The workflow has `paths:` or `branches:` filters on `pull_request`. A PR that misses the filter never starts the workflow, so the required check stays Pending.
- **Wrong event.** The workflow only runs on `workflow_dispatch`, `schedule` or `merge_group`, so it never reports on a PR head commit.
- **No merge_group.** The branch uses a merge queue, but the workflow has no `merge_group` trigger, so queued PRs never get the check.

Evidence:

- GitHub docs, "Troubleshooting required status checks": path or branch filtering, or a commit message skip, leaves checks Pending and blocks merging. The events that report are push, pull_request, pull_request_review, pull_request_target, deployment and deployment_status. Merge queues need `merge_group`. Required checks must pass on the latest SHA. https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/troubleshooting-required-status-checks
- runners.io (checked Nov 20, 2026): a renamed or removed job and a path-filtered workflow are two common causes of "Expected" forever. https://www.runners.io/blog/github-actions-expected-waiting-for-status-to-be-reported
- Azure OSDU ADR, Oct 29, 2025: a ruleset required CodeQL, the workflow reported differently named conditional jobs, and PRs were permanently blocked.
- Nov 2026 incident: every PR waited for required check `ci` after jobs were renamed, while the renamed jobs reported normally.

## Demo

The repo ships two fixtures. Run from the repo root.

A broken setup (rules-shape JSON, merge queue on):

```
python3 orphancheck.py scan fixtures/broken --required fixtures/broken/required.json
```

```
orphancheck 0.1.0: fixtures/broken
workflows: 7, derived check names: 8 (0 dynamic)
required: 6 context(s) from fixtures/broken/required.json; merge queue: on

CRITICAL (2)
  [ORPHAN] build
    required check "build" matches no job, so every PR waits on "Expected - Waiting for status to be reported" forever
    hint: nearest derived names: "docs-build"
    required by: fixtures/broken/required.json
  [ORPHAN] test
    required check "test" matches no job, so every PR waits on "Expected - Waiting for status to be reported" forever
    hint: "test" is the base name of matrix job .github/workflows/matrix.yml:test. A matrix job reports one check per combination ("test (ubuntu-latest)", "test (macos-latest)") and never the bare base name. Require the expanded names.
    required by: fixtures/broken/required.json

HIGH (3)
  [FILTERED] docs-build
    required check "docs-build" is reported only by path or branch filtered workflows; a PR that misses the filter leaves it Pending forever
    hint: .github/workflows/docs.yml: pull_request paths: docs/**
    at: .github/workflows/docs.yml:docs-build
    required by: fixtures/broken/required.json
  [WRONG-EVENT] nightly
    required check "nightly" is reported only by workflows with no event that reports on a pull request
    hint: .github/workflows/nightly.yml: only merge_group, which never reports on a pull request head commit
    at: .github/workflows/nightly.yml:nightly
    required by: fixtures/broken/required.json
  [NO-MERGE-GROUP] lint
    merge queue is on but no workflow reporting "lint" triggers on merge_group, so queued PRs never get the check
    hint: add merge_group: to the on: block of .github/workflows/lint.yml
    at: .github/workflows/lint.yml:lint
    required by: fixtures/broken/required.json

MEDIUM (1)
  [DUPLICATE] security
    check name "security" (required) is reported by 2 distinct jobs; their results collapse into one status
    at: .github/workflows/security-a.yml:scan
    at: .github/workflows/security-b.yml:audit
    required by: fixtures/broken/required.json

LOW (2)
  [UNREQUIRED] compile
    1 pull request check(s) not in the required set: "compile"
    at: .github/workflows/ci.yml:compile
  [UNREQUIRED] test (ubuntu-latest), test (macos-latest)
    2 pull request check(s) not in the required set: "test (ubuntu-latest)", "test (macos-latest)"
    at: .github/workflows/matrix.yml:test

summary: 2 CRITICAL, 3 HIGH, 1 MEDIUM, 2 LOW, 0 INFO
verdict: FINDINGS
```

A clean setup (classic protection shape, every required name matches):

```
python3 orphancheck.py scan fixtures/clean --required fixtures/clean/required.json
```

```
orphancheck 0.1.0: fixtures/clean
workflows: 3, derived check names: 8 (0 dynamic)
required: 4 context(s) from fixtures/clean/required.json; merge queue: off

LOW (1)
  [UNREQUIRED] test (ubuntu-latest, 18), test (macos-latest, 18), test (macos-latest, 20)
    3 pull request check(s) not in the required set: "test (ubuntu-latest, 18)", "test (macos-latest, 18)", "test (macos-latest, 20)"
    at: .github/workflows/ci.yml:test

summary: 0 CRITICAL, 0 HIGH, 0 MEDIUM, 1 LOW, 0 INFO
verdict: CLEAN (LOW findings only fail with --strict)
```

## Install and use

There is nothing to install. Copy `orphancheck.py` into your repo or anywhere on disk. It needs Python 3 and nothing else: no PyYAML, no network, and it never writes anything.

Fetch what your repo requires with the `gh` CLI.

Rulesets (rules that apply to a branch):

```
gh api repos/OWNER/REPO/rules/branches/main > required.json
python3 orphancheck.py scan . --required required.json
```

Classic branch protection (needs admin on the repo):

```
gh api repos/OWNER/REPO/branches/main/protection > required.json
python3 orphancheck.py scan . --required required.json
```

Or pipe straight in. `--required -` reads stdin:

```
gh api repos/OWNER/REPO/rules/branches/main | python3 orphancheck.py scan . --required -
gh api repos/OWNER/REPO/branches/main/protection | python3 orphancheck.py scan . --required -
```

Accepted input shapes: classic protection JSON (`required_status_checks.contexts` and `checks`), the rules list (type `required_status_checks`; a `merge_queue` rule switches merge-queue mode on), a plain JSON list of strings, or `{"contexts": [...]}`. `--required` is repeatable.

No JSON at all? Name the checks yourself:

```
python3 orphancheck.py scan . --require build --require "test (ubuntu-latest)"
```

Options for `scan [PATH]` (PATH is the repo root or the workflows directory, default `.`):

| Option | Meaning |
| --- | --- |
| `--required FILE` | Required-checks JSON, or `-` for stdin. Repeatable. |
| `--require NAME` | A required check name. Repeatable. |
| `--allow NAME` | Treat this required name as allowed when no job reports it (for example a check posted by an external app). Reported as allowed, never as an orphan. Repeatable. |
| `--merge-queue` | Treat the branch as using a merge queue, even if the input does not say so. |
| `--json` | Machine readable output. |
| `--quiet` | Findings and verdict only, no header or info. |
| `--strict` | LOW findings also fail the run. |

At least one required source (`--required` or `--require`) is needed for `scan`.

List the check names your workflows derive, with no required set at all:

```
python3 orphancheck.py names .
python3 orphancheck.py names . --json
```

Each line is `name`, the `workflow:job` source, and the events that can report it. Dynamic names are tagged `(dynamic)`.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Clean. |
| 1 | Findings at MEDIUM or above (LOW too with `--strict`). |
| 2 | Usage error. |

## Rules

| Severity | Rule | Fires when |
| --- | --- | --- |
| CRITICAL | ORPHAN | A required context matches no derived name, no unknown pattern, and is not allowlisted. Lists the nearest derived names, and a special note when the required name is the base name of a matrix job. |
| HIGH | FILTERED | Every job reporting the required name sits in a workflow whose `pull_request` (or `push`) trigger has `paths`, `paths-ignore`, `branches` or `branches-ignore` filters, so it can stay Pending forever. |
| HIGH | WRONG-EVENT | The reporting workflow triggers on none of the eligible events (pull_request, pull_request_target, push, pull_request_review, deployment, deployment_status, merge_group). |
| HIGH | NO-MERGE-GROUP | Merge queue mode is on and the reporting workflow has no `merge_group` trigger. |
| HIGH | STALE-TYPES | `pull_request` `types` is narrowed and `synchronize` is missing, so new pushes do not rerun the check. |
| MEDIUM | DUPLICATE | The same derived name is reported by two or more jobs, and their results collapse into one status. |
| LOW | UNREQUIRED | A PR-eligible derived name is not in the required set. |
| INFO | UNKNOWN | A required context may come from a dynamic name, an external reusable workflow, or an app-pinned check. Never fails the run. Allowlisted names show up here as allowed. |

## How names are derived

orphancheck parses `.github/workflows/*.yml` and `*.yaml` with a small YAML subset parser written in the file, then derives the check name each job reports.

- **Plain job:** the `name:` value, else the job id.
- **Static matrix:** `base (v1, v2)`, the cartesian product of the axes in declared order, minus `exclude` combinations, plus `include` entries. `test` with `os: [ubuntu-latest, macos-latest]` reports `test (ubuntu-latest)` and `test (macos-latest)`, never `test`.
- **Matrix in the name:** a `name` containing `${{ matrix.axis }}` is substituted per combination.
- **Reusable workflow, local:** for `uses: ./.github/workflows/x.yml`, each called job is named `<caller name or id> / <called job name>`.
- **Dynamic names:** any other `${{ ... }}` in a name, or a dynamic matrix, becomes an UNKNOWN pattern (the text around the expression is kept as prefix and suffix). It can match a required context, reported as UNKNOWN. It is never declared an orphan.
- **Reusable workflow, external:** `uses: owner/repo/...@ref` is UNKNOWN, since the called jobs are not in the repo.

The bare `on:` key is read as the trigger key, so the YAML 1.1 boolean trap does not bite. Triggers can be a scalar, a list or a map, with per-event `paths`, `paths-ignore`, `branches`, `branches-ignore` and `types`.

## Limits

- **Dynamic names are UNKNOWN, never orphan.** If a name depends on an expression orphancheck cannot evaluate statically, it will not claim the check is missing.
- **External apps are UNKNOWN too.** A required check pinned to an app (`app_id` or `integration_id`) may be posted by something that is not a workflow in this repo. Use `--allow NAME` to record that you know.
- **Classic protection needs admin.** `gh api .../branches/BRANCH/protection` returns 403 without admin rights. Rulesets are readable with less, or pass names with `--require`.
- **YAML subset.** The parser handles the indentation YAML that workflows use. Anchors and flow maps are best effort; anything it cannot read becomes unknown and never crashes the run.
- **Static only.** It does not run workflows, call the network, or see conditions that depend on runtime values (`if:` is read, not evaluated).

## How it compares

| Tool | What it checks | Joins required checks to job names? |
| --- | --- | --- |
| actionlint | Workflow file correctness (syntax, expressions, types) | No, it audits workflow files only |
| zizmor | Workflow security (injection, permissions, pinning) | No, it audits workflow files only |
| deadgate (PyPI 1.0.2) | Cannot-fail gate detectors; reads required checks only to escalate them, and calls unattributed contexts "a signal to read and not an assertion" | Not as a verdict; no path-filter, trigger or merge-queue analysis |
| orphancheck | Required check names vs derived job names, filters, triggers, merge queue | Yes, this is the whole job |

They are complementary. Run actionlint and zizmor on the files, and orphancheck on the contract between the files and your settings.

## Tests

```
python3 -m unittest discover -s tests -v
```

58 tests, standard library `unittest`, hermetic temp dirs plus scans of the bundled fixtures.

## License

MIT. See `LICENSE`.
