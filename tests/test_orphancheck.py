"""Tests for orphancheck: hermetic temp-dir repos plus fixture scans. Stdlib unittest only."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import orphancheck as oc  # noqa: E402

BROKEN = os.path.join(ROOT, "fixtures", "broken")
CLEAN = os.path.join(ROOT, "fixtures", "clean")
EM_DASH = "\u2014"


class RepoCase(unittest.TestCase):
    """Base class with helpers that build throwaway repos and run the CLI in process."""

    def make_repo(self, files, required=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        wdir = os.path.join(tmp.name, ".github", "workflows")
        os.makedirs(wdir)
        for name, text in files.items():
            with open(os.path.join(wdir, name), "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(text).lstrip("\n"))
        if required is not None:
            with open(os.path.join(tmp.name, "required.json"), "w", encoding="utf-8") as fh:
                json.dump(required, fh)
        return tmp.name

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = oc.main(list(argv))
            except SystemExit as exc:  # argparse usage errors
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def names(self, files):
        repo = oc.load_repo(self.make_repo(files))
        return [cn.text for cn in repo.names]

    def audit(self, files, required, allow=(), merge_queue=False):
        repo = oc.load_repo(self.make_repo(files))
        rs = oc.RequiredSet()
        oc.load_required_data(required, rs, "test")
        return oc.audit(repo, rs, allow, merge_queue or rs.merge_queue)

    @staticmethod
    def rules(findings):
        return sorted(f.rule for f in findings)


PR = """
    name: W
    on:
      pull_request:
      merge_group:
"""


def wf(body, head=PR):
    return textwrap.dedent(head).lstrip("\n") + textwrap.dedent(body).lstrip("\n")


class NameDerivation(RepoCase):
    def test_plain_job_uses_id(self):
        self.assertEqual(self.names({"a.yml": wf("jobs:\n  build:\n    runs-on: x\n")}), ["build"])

    def test_name_override(self):
        files = {"a.yml": wf("jobs:\n  build:\n    name: Build it\n    runs-on: x\n")}
        self.assertEqual(self.names(files), ["Build it"])

    def test_matrix_cartesian_in_declared_order(self):
        body = """
            jobs:
              t:
                runs-on: x
                strategy:
                  matrix:
                    os: [linux, mac]
                    v: [1, 2]
        """
        self.assertEqual(
            self.names({"a.yml": wf(body)}),
            ["t (linux, 1)", "t (linux, 2)", "t (mac, 1)", "t (mac, 2)"],
        )

    def test_matrix_exclude_removes_combo(self):
        body = """
            jobs:
              t:
                runs-on: x
                strategy:
                  matrix:
                    os: [linux, mac]
                    v: [1, 2]
                    exclude:
                      - os: mac
                        v: 2
        """
        got = self.names({"a.yml": wf(body)})
        self.assertEqual(len(got), 3)
        self.assertNotIn("t (mac, 2)", got)

    def test_matrix_include_adds_new_combo(self):
        body = """
            jobs:
              t:
                runs-on: x
                strategy:
                  matrix:
                    os: [linux]
                    include:
                      - os: windows
        """
        got = self.names({"a.yml": wf(body)})
        self.assertEqual(got, ["t (linux)", "t (windows)"])

    def test_matrix_include_extra_key_yields_both_spellings(self):
        body = """
            jobs:
              t:
                runs-on: x
                strategy:
                  matrix:
                    os: [linux]
                    include:
                      - os: linux
                        extra: x
        """
        got = self.names({"a.yml": wf(body)})
        self.assertIn("t (linux, x)", got)
        self.assertIn("t (linux)", got)

    def test_matrix_expression_in_name_is_substituted(self):
        body = """
            jobs:
              t:
                name: Test on ${{ matrix.os }}
                runs-on: x
                strategy:
                  matrix:
                    os: [linux, mac]
        """
        self.assertEqual(self.names({"a.yml": wf(body)}), ["Test on linux", "Test on mac"])

    def test_dynamic_matrix_is_unknown_pattern(self):
        body = """
            jobs:
              t:
                runs-on: x
                strategy:
                  matrix: ${{ fromJSON(needs.plan.outputs.m) }}
        """
        repo = oc.load_repo(self.make_repo({"a.yml": wf(body)}))
        self.assertEqual(len(repo.names), 1)
        cn = repo.names[0]
        self.assertTrue(cn.unknown)
        self.assertTrue(cn.matches("t (anything at all)"))
        self.assertFalse(cn.matches("other"))

    def test_other_expression_in_name_is_unknown(self):
        body = """
            jobs:
              deploy:
                name: deploy-${{ inputs.env }}
                runs-on: x
        """
        repo = oc.load_repo(self.make_repo({"a.yml": wf(body)}))
        cn = repo.names[0]
        self.assertTrue(cn.unknown)
        self.assertTrue(cn.matches("deploy-prod"))
        self.assertFalse(cn.matches("build-prod"))

    def test_local_reusable_prefix_uses_caller_id_and_called_name(self):
        files = {
            "call.yml": wf("jobs:\n  call:\n    uses: ./.github/workflows/r.yml\n"),
            "r.yml": wf(
                "jobs:\n  inner:\n    name: Inner job\n    runs-on: x\n",
                head="name: R\non:\n  workflow_call:\n",
            ),
        }
        self.assertIn("call / Inner job", self.names(files))

    def test_local_reusable_prefix_uses_caller_name(self):
        files = {
            "call.yml": wf("jobs:\n  call:\n    name: Shared\n    uses: ./.github/workflows/r.yml\n"),
            "r.yml": wf(
                "jobs:\n  inner:\n    runs-on: x\n",
                head="name: R\non:\n  workflow_call:\n",
            ),
        }
        self.assertIn("Shared / inner", self.names(files))

    def test_external_reusable_is_unknown(self):
        files = {"call.yml": wf("jobs:\n  call:\n    uses: octo/repo/.github/workflows/x.yml@v1\n")}
        repo = oc.load_repo(self.make_repo(files))
        self.assertTrue(repo.names[0].unknown)
        self.assertTrue(repo.names[0].matches("call / whatever"))

    def test_on_key_not_rewritten_to_boolean(self):
        parsed = oc.parse_workflow_text("on:\n  push:\njobs:\n  a:\n    runs-on: x\n", "w.yml")
        self.assertIn("push", parsed.triggers)

    def test_bad_yaml_never_crashes(self):
        repo = oc.load_repo(self.make_repo({"a.yml": "- just\n- a list\n", "b.yml": "jobs: [\n"}))
        self.assertEqual(len(repo.workflows), 2)


class RequiredShapes(RepoCase):
    def load(self, data):
        rs = oc.RequiredSet()
        oc.load_required_data(data, rs, "t")
        return rs

    def test_classic_protection(self):
        rs = self.load(
            {
                "required_status_checks": {
                    "contexts": ["a"],
                    "checks": [{"context": "b", "app_id": 15368}, {"context": "a", "app_id": -1}],
                }
            }
        )
        self.assertEqual(list(rs.items), ["a", "b"])
        self.assertTrue(rs.items["b"].pinned)
        self.assertFalse(rs.items["a"].pinned)
        self.assertFalse(rs.merge_queue)

    def test_rules_list_with_merge_queue(self):
        rs = self.load(
            [
                {
                    "type": "required_status_checks",
                    "parameters": {"required_status_checks": [{"context": "x", "integration_id": 7}]},
                },
                {"type": "merge_queue", "parameters": {}},
                {"type": "pull_request", "parameters": {}},
            ]
        )
        self.assertEqual(list(rs.items), ["x"])
        self.assertEqual(rs.items["x"].app_id, 7)
        self.assertTrue(rs.merge_queue)

    def test_plain_string_list(self):
        self.assertEqual(list(self.load(["a", "b"]).items), ["a", "b"])

    def test_contexts_dict(self):
        self.assertEqual(list(self.load({"contexts": ["a", "b"]}).items), ["a", "b"])

    def test_unknown_shape_raises(self):
        with self.assertRaises(ValueError):
            self.load({"nothing": "useful"})

    def test_app_pinned_non_actions_is_unknown_info(self):
        files = {"a.yml": wf("jobs:\n  build:\n    runs-on: x\n")}
        required = {"required_status_checks": {"checks": [{"context": "codecov/patch", "app_id": 254}]}}
        findings = self.audit(files, required)
        pinned = [f for f in findings if f.context == "codecov/patch"]
        self.assertEqual([(f.rule, f.severity) for f in pinned], [("UNKNOWN", "INFO")])

    def test_actions_pinned_missing_is_still_orphan(self):
        files = {"a.yml": wf("jobs:\n  build:\n    runs-on: x\n")}
        required = {"required_status_checks": {"checks": [{"context": "gone", "app_id": 15368}]}}
        self.assertIn("ORPHAN", self.rules(self.audit(files, required)))


class FindingRules(RepoCase):
    def test_orphan_with_nearest_name_hint(self):
        files = {"a.yml": wf("jobs:\n  compile:\n    runs-on: x\n")}
        findings = self.audit(files, ["compil"])
        orphan = [f for f in findings if f.rule == "ORPHAN"]
        self.assertEqual(len(orphan), 1)
        self.assertEqual(orphan[0].severity, "CRITICAL")
        self.assertTrue(any('"compile"' in h for h in orphan[0].hints))

    def test_orphan_matrix_base_special_note(self):
        body = "jobs:\n  test:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [a, b]\n"
        findings = self.audit({"a.yml": wf(body)}, ["test"])
        orphan = [f for f in findings if f.rule == "ORPHAN"][0]
        self.assertTrue(any("base name of matrix job" in h for h in orphan.hints))
        self.assertTrue(any("test (a)" in h for h in orphan.hints))

    def test_filtered_paths(self):
        head = "name: W\non:\n  pull_request:\n    paths:\n      - 'src/**'\n"
        findings = self.audit({"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)}, ["b"])
        self.assertEqual(self.rules(findings), ["FILTERED"])
        self.assertEqual(findings[0].severity, "HIGH")

    def test_filtered_branches_ignore(self):
        head = "name: W\non:\n  pull_request:\n    branches-ignore: [dev]\n"
        findings = self.audit({"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)}, ["b"])
        self.assertEqual(self.rules(findings), ["FILTERED"])

    def test_not_filtered_when_another_unfiltered_workflow_reports_it(self):
        head = "name: W\non:\n  pull_request:\n    paths: ['src/**']\n"
        files = {
            "a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head),
            "c.yml": wf("jobs:\n  b:\n    runs-on: x\n"),
        }
        self.assertNotIn("FILTERED", self.rules(self.audit(files, ["b"])))

    def test_wrong_event(self):
        head = "name: W\non: workflow_dispatch\n"
        findings = self.audit({"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)}, ["b"])
        self.assertEqual(self.rules(findings), ["WRONG-EVENT"])

    def test_no_merge_group_when_queue_on(self):
        head = "name: W\non:\n  pull_request:\n"
        files = {"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)}
        self.assertEqual(self.rules(self.audit(files, ["b"], merge_queue=True)), ["NO-MERGE-GROUP"])
        self.assertEqual(self.rules(self.audit(files, ["b"], merge_queue=False)), [])

    def test_stale_types_missing_synchronize(self):
        head = "name: W\non:\n  pull_request:\n    types: [opened, reopened]\n"
        findings = self.audit({"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)}, ["b"])
        self.assertEqual(self.rules(findings), ["STALE-TYPES"])

    def test_duplicate_name_across_workflows(self):
        files = {
            "a.yml": wf("jobs:\n  one:\n    name: same\n    runs-on: x\n"),
            "b.yml": wf("jobs:\n  two:\n    name: same\n    runs-on: x\n"),
        }
        dup = [f for f in self.audit(files, ["same"]) if f.rule == "DUPLICATE"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].severity, "MEDIUM")
        self.assertEqual(len(dup[0].locations), 2)

    def test_unrequired_is_low(self):
        files = {"a.yml": wf("jobs:\n  b:\n    runs-on: x\n  extra:\n    runs-on: x\n")}
        low = [f for f in self.audit(files, ["b"]) if f.rule == "UNREQUIRED"]
        self.assertEqual([f.severity for f in low], ["LOW"])
        self.assertIn("extra", low[0].context)

    def test_dynamic_name_matching_required_is_unknown_not_orphan(self):
        body = "jobs:\n  d:\n    name: deploy-${{ inputs.env }}\n    runs-on: x\n"
        findings = self.audit({"a.yml": wf(body)}, ["deploy-prod"])
        self.assertEqual([(f.rule, f.severity) for f in findings if f.context == "deploy-prod"], [("UNKNOWN", "INFO")])

    def test_case_difference_hint(self):
        files = {"a.yml": wf("jobs:\n  Build:\n    runs-on: x\n")}
        orphan = [f for f in self.audit(files, ["build"]) if f.rule == "ORPHAN"][0]
        self.assertTrue(any("differs only by case" in h for h in orphan.hints))

    def test_allowlist_suppresses_orphan(self):
        files = {"a.yml": wf("jobs:\n  b:\n    runs-on: x\n")}
        findings = self.audit(files, ["b", "external"], allow=["external"])
        self.assertNotIn("ORPHAN", self.rules(findings))
        allowed = [f for f in findings if f.rule == "ALLOWED"]
        self.assertEqual([f.severity for f in allowed], ["INFO"])


class Cli(RepoCase):
    FILES = {"a.yml": wf("jobs:\n  b:\n    runs-on: x\n  extra:\n    runs-on: x\n")}

    def test_exit_0_when_clean(self):
        path = self.make_repo(self.FILES)
        code, out, _ = self.run_cli("scan", path, "--require", "b", "--require", "extra")
        self.assertEqual(code, 0)
        self.assertIn("verdict: CLEAN", out)

    def test_exit_1_on_orphan(self):
        path = self.make_repo(self.FILES)
        code, out, _ = self.run_cli("scan", path, "--require", "missing")
        self.assertEqual(code, 1)
        self.assertIn("[ORPHAN]", out)
        self.assertIn("verdict: FINDINGS", out)

    def test_exit_2_without_required_source(self):
        path = self.make_repo(self.FILES)
        code, _, err = self.run_cli("scan", path)
        self.assertEqual(code, 2)
        self.assertIn("required-checks source", err)

    def test_exit_2_for_missing_directory(self):
        code, _, err = self.run_cli("scan", os.path.join(ROOT, "no-such-dir"), "--require", "x")
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_exit_2_for_repo_without_workflows(self):
        with tempfile.TemporaryDirectory() as empty:
            code, _, err = self.run_cli("scan", empty, "--require", "x")
        self.assertEqual(code, 2)
        self.assertIn("no workflow files", err)

    def test_exit_2_for_invalid_required_json(self):
        path = self.make_repo(self.FILES)
        bad = os.path.join(path, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        code, _, err = self.run_cli("scan", path, "--required", bad)
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_exit_2_for_unknown_flag(self):
        self.assertEqual(self.run_cli("scan", "--bogus")[0], 2)

    def test_json_output_parses(self):
        path = self.make_repo(self.FILES)
        code, out, _ = self.run_cli("scan", path, "--require", "missing", "--json")
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(doc["tool"], "orphancheck")
        self.assertEqual(doc["verdict"], "FINDINGS")
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["counts"]["CRITICAL"], 1)
        self.assertEqual(doc["findings"][0]["rule"], "ORPHAN")
        self.assertIn("b", [c["name"] for c in doc["check_names"]])

    def test_strict_makes_low_fail(self):
        path = self.make_repo(self.FILES)
        relaxed = self.run_cli("scan", path, "--require", "b")
        strict = self.run_cli("scan", path, "--require", "b", "--strict")
        self.assertEqual(relaxed[0], 0)
        self.assertIn("LOW findings only fail with --strict", relaxed[1])
        self.assertEqual(strict[0], 1)
        self.assertIn("verdict: FINDINGS", strict[1])

    def test_strict_json_flag_and_exit(self):
        path = self.make_repo(self.FILES)
        code, out, _ = self.run_cli("scan", path, "--require", "b", "--strict", "--json")
        doc = json.loads(out)
        self.assertEqual((code, doc["strict"], doc["exit_code"]), (1, True, 1))

    def test_quiet_drops_header_and_info(self):
        path = self.make_repo(self.FILES)
        _, out, _ = self.run_cli("scan", path, "--require", "b", "--allow", "x", "--quiet")
        self.assertNotIn("workflows:", out)
        self.assertNotIn("INFO (", out)

    def test_merge_queue_flag(self):
        head = "name: W\non:\n  pull_request:\n"
        path = self.make_repo({"a.yml": wf("jobs:\n  b:\n    runs-on: x\n", head)})
        code, out, _ = self.run_cli("scan", path, "--require", "b", "--merge-queue")
        self.assertEqual(code, 1)
        self.assertIn("[NO-MERGE-GROUP]", out)

    def test_required_from_file_and_workflows_dir_path(self):
        path = self.make_repo(self.FILES, required=["b", "extra"])
        wdir = os.path.join(path, ".github", "workflows")
        code, _, _ = self.run_cli("scan", wdir, "--required", os.path.join(path, "required.json"))
        self.assertEqual(code, 0)

    def test_names_command(self):
        path = self.make_repo(self.FILES)
        code, out, _ = self.run_cli("names", path)
        self.assertEqual(code, 0)
        self.assertIn("b\t.github/workflows/a.yml:b\tpull_request,merge_group", out)

    def test_scan_never_modifies_repo(self):
        path = self.make_repo(self.FILES, required=["b"])

        def snapshot():
            return sorted(
                (os.path.join(d, f), os.path.getmtime(os.path.join(d, f)))
                for d, _, fs in os.walk(path)
                for f in fs
            )

        before = snapshot()
        self.run_cli("scan", path, "--required", os.path.join(path, "required.json"))
        self.assertEqual(before, snapshot())

    def test_subprocess_exit_code(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "orphancheck.py"), "scan", CLEAN,
             "--required", os.path.join(CLEAN, "required.json")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class FixtureScans(RepoCase):
    def scan_json(self, fixture, *extra):
        code, out, _ = self.run_cli(
            "scan", fixture, "--required", os.path.join(fixture, "required.json"), "--json", *extra
        )
        return code, json.loads(out)

    def test_broken_fixture_triggers_every_rule(self):
        code, doc = self.scan_json(BROKEN)
        self.assertEqual(code, 1)
        by_rule = {}
        for f in doc["findings"]:
            by_rule.setdefault(f["rule"], set()).add(f["context"])
        self.assertEqual(by_rule["ORPHAN"], {"build", "test"})
        self.assertEqual(by_rule["FILTERED"], {"docs-build"})
        self.assertEqual(by_rule["WRONG-EVENT"], {"nightly"})
        self.assertEqual(by_rule["NO-MERGE-GROUP"], {"lint"})
        self.assertEqual(by_rule["DUPLICATE"], {"security"})

    def test_broken_fixture_detects_merge_queue_from_rules(self):
        _, doc = self.scan_json(BROKEN)
        self.assertTrue(doc["merge_queue"])

    def test_broken_fixture_matrix_base_hint(self):
        _, doc = self.scan_json(BROKEN)
        test = [f for f in doc["findings"] if f["rule"] == "ORPHAN" and f["context"] == "test"][0]
        self.assertTrue(any("base name of matrix job" in h for h in test["hints"]))

    def test_broken_fixture_renamed_job_hint(self):
        _, doc = self.scan_json(BROKEN)
        build = [f for f in doc["findings"] if f["rule"] == "ORPHAN" and f["context"] == "build"][0]
        self.assertTrue(any("nearest derived names" in h for h in build["hints"]))

    def test_clean_fixture_passes(self):
        code, doc = self.scan_json(CLEAN)
        self.assertEqual(code, 0)
        self.assertEqual(doc["verdict"], "CLEAN")
        for sev in ("CRITICAL", "HIGH", "MEDIUM"):
            self.assertEqual(doc["counts"][sev], 0)

    def test_clean_fixture_names_cover_matrix_and_reusable(self):
        _, doc = self.scan_json(CLEAN)
        names = [c["name"] for c in doc["check_names"]]
        self.assertIn("test (ubuntu-latest, 20)", names)
        self.assertIn("call / called", names)

    def test_clean_fixture_strict_fails_on_unrequired_matrix_combos(self):
        code, doc = self.scan_json(CLEAN, "--strict")
        self.assertEqual(code, 1)
        self.assertGreaterEqual(doc["counts"]["LOW"], 1)

    def test_no_em_dashes_in_fixtures_or_output(self):
        for fixture in (BROKEN, CLEAN):
            for d, _, files in os.walk(fixture):
                for name in files:
                    with open(os.path.join(d, name), encoding="utf-8") as fh:
                        self.assertNotIn(EM_DASH, fh.read(), name)
            _, out, _ = self.run_cli("scan", fixture, "--required", os.path.join(fixture, "required.json"))
            self.assertNotIn(EM_DASH, out)


if __name__ == "__main__":
    unittest.main()
