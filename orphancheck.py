#!/usr/bin/env python3
"""orphancheck: audit required status checks against the workflows that report them.

A branch protection rule or ruleset requires a check by name. The name lives in
repository settings, not in the repo. Rename a job, add a matrix, path-filter a
workflow, trigger on the wrong event or forget merge_group, and every pull
request waits on "Expected - Waiting for status to be reported" forever.

orphancheck reads .github/workflows offline, derives the check names the jobs
will report (including matrix expansion and local reusable workflow prefixing),
joins them to the required contexts, and flags the ones that can never report.

stdlib only, offline, read-only. It never modifies anything and uses no network.

Layout of this file:
  PART 1: YAML subset parser, workflow model, check-name derivation.
  PART 2: required-context loading, findings, report, CLI (see marker at end).
"""

from __future__ import annotations

import argparse  # used by the PART 2 CLI
import difflib  # used by the PART 2 nearest-name hints
import json  # used by the PART 2 required-file loader and --json output
import os
import re
import sys  # used by the PART 2 CLI
from dataclasses import dataclass, field
from itertools import product
from typing import Any, Optional

__version__ = "0.1.0"

# Events for which GitHub attaches a workflow's checks to a pull request or a
# merge group, so a required check can be reported by them.
ELIGIBLE_EVENTS = (
    "pull_request",
    "pull_request_target",
    "push",
    "pull_request_review",
    "deployment",
    "deployment_status",
    "merge_group",
)
# Subset that reports on a pull request head commit (merge_group excluded).
PR_EVENTS = ("pull_request", "pull_request_target", "pull_request_review")


# ---------------------------------------------------------------------------
# Indentation YAML subset parser
#
# Supports block maps and sequences, "- key: v" items, block scalars (| and >,
# consumed as text), flow lists and maps (also across lines), quoted scalars,
# anchors, aliases and "<<" merges. Plain scalars keep YAML 1.2 core types:
# true/false, null, ints, floats. A bare "on" key stays the string "on", so the
# YAML 1.1 boolean trap never rewrites the trigger key.
# ---------------------------------------------------------------------------

_INT_RE = re.compile(r"^[-+]?\d+$")
_FLOAT_RE = re.compile(r"^[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?$")
_KEY_RE = re.compile(
    r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"](?:[^:]|:(?!\s|$))*?)\s*:(?:\s+(.*))?$"""
)
_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.S)


def to_s(v: Any) -> str:
    """Render a parsed scalar the way a workflow name would show it."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return str(int(v)) if v == int(v) else repr(v)
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, separators=(",", ":"))
    return str(v)


def _strip_comment(s: str) -> str:
    """Drop a trailing " #" comment, honouring quotes opened at a token start."""
    q = None
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\" and q == '"':
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'" and (i == 0 or s[i - 1] in " \t[{,:("):
            q = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i]
        i += 1
    return s


def _scalar(t: str) -> Any:
    t = t.strip()
    if t == "" or t in ("~", "null", "Null", "NULL"):
        return None
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        body = t[1:-1]
        return re.sub(
            r"\\(.)",
            lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)),
            body,
        )
    if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
        return t[1:-1].replace("''", "'")
    if t in ("true", "True", "TRUE"):
        return True
    if t in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(t):
        return int(t)
    if _FLOAT_RE.match(t):
        return float(t)
    return t


def _skip_ws(s: str, i: int) -> int:
    while i < len(s) and s[i] in " \n":
        i += 1
    return i


def _flow_value(s: str, i: int, is_key: bool = False):
    i = _skip_ws(s, i)
    if i >= len(s):
        return None, i
    c = s[i]
    if c == "[":
        out: list = []
        i += 1
        while True:
            i = _skip_ws(s, i)
            if i >= len(s):
                return out, i
            if s[i] == "]":
                return out, i + 1
            if s[i] == ",":
                i += 1
                continue
            v, i = _flow_value(s, i)
            out.append(v)
    if c == "{":
        mp: dict = {}
        i += 1
        while True:
            i = _skip_ws(s, i)
            if i >= len(s):
                return mp, i
            if s[i] == "}":
                return mp, i + 1
            if s[i] == ",":
                i += 1
                continue
            k, i = _flow_value(s, i, True)
            i = _skip_ws(s, i)
            v = None
            if i < len(s) and s[i] == ":":
                v, i = _flow_value(s, i + 1)
            mp[to_s(k)] = v
    if c in "\"'":
        j = i + 1
        while j < len(s):
            if c == '"' and s[j] == "\\":
                j += 2
                continue
            if s[j] == c:
                if c == "'" and s[j + 1 : j + 2] == "'":
                    j += 2
                    continue
                break
            j += 1
        return _scalar(s[i : j + 1]), j + 1
    stops = ",]}" + (":" if is_key else "")
    j = i
    while j < len(s):
        if s.startswith("${{", j):
            e = s.find("}}", j)
            j = len(s) if e < 0 else e + 2
            continue
        if s[j] in stops:
            break
        j += 1
    if j == i:
        j = i + 1
    return _scalar(s[i:j]), j


class _Parser:
    def __init__(self, lines: list):
        self.L = lines
        self.i = 0
        self.anchors: dict = {}

    @staticmethod
    def split_key(text: str):
        if text[0] in "[{":
            return None
        m = _KEY_RE.match(text)
        if not m:
            return None
        key = m.group(1)
        if key[0] in "\"'":
            key = _scalar(key)
        return to_s(key), (m.group(2) or "")

    def parse_node(self):
        if self.i >= len(self.L):
            return None
        ind, text = self.L[self.i]
        if text == "-" or text.startswith("- "):
            return self.parse_seq(ind)
        if self.split_key(text) is not None:
            return self.parse_map(ind)
        self.i += 1
        return self.inline_value(text, ind - 1)

    def child(self, parent_indent: int, allow_same_seq: bool):
        """Value of an empty "key:" or "-" line: a deeper block, else null."""
        if self.i >= len(self.L):
            return None
        ind, text = self.L[self.i]
        if ind > parent_indent:
            return self.parse_node()
        if allow_same_seq and ind == parent_indent and (text == "-" or text.startswith("- ")):
            return self.parse_seq(ind)
        return None

    def parse_map(self, ind: int) -> dict:
        out: dict = {}
        while self.i < len(self.L) and self.L[self.i][0] == ind:
            kv = self.split_key(self.L[self.i][1])
            if kv is None:
                break
            key, rest = kv
            self.i += 1
            val = self.child(ind, True) if rest == "" else self.inline_value(rest, ind)
            if key == "<<":
                for src in val if isinstance(val, list) else [val]:
                    if isinstance(src, dict):
                        for k, v in src.items():
                            out.setdefault(k, v)
            else:
                out[key] = val
        return out

    def parse_seq(self, ind: int) -> list:
        out: list = []
        while (
            self.i < len(self.L)
            and self.L[self.i][0] == ind
            and (self.L[self.i][1] == "-" or self.L[self.i][1].startswith("- "))
        ):
            text = self.L[self.i][1]
            rest = text[1:].lstrip(" ")
            if not rest:
                self.i += 1
                out.append(self.child(ind, False))
            elif rest == "-" or rest.startswith("- ") or self.split_key(rest) is not None:
                # "- key: v" and "- - x": re-seat the remainder as a deeper line
                self.L[self.i] = [ind + len(text) - len(rest), rest]
                out.append(self.parse_node())
            else:
                self.i += 1
                out.append(self.inline_value(rest, ind))
        return out

    def block_scalar(self, parent_indent: int) -> str:
        parts = []
        while self.i < len(self.L) and self.L[self.i][0] > parent_indent:
            parts.append(self.L[self.i][1])
            self.i += 1
        return "\n".join(parts)

    def join_flow(self, text: str) -> str:
        depth = sum(text.count(c) for c in "[{") - sum(text.count(c) for c in "]}")
        while depth > 0 and self.i < len(self.L):
            more = self.L[self.i][1]
            self.i += 1
            text += " " + more
            depth += sum(more.count(c) for c in "[{") - sum(more.count(c) for c in "]}")
        return text

    def inline_value(self, text: str, parent_indent: int):
        """Value text found after "key:" or "- ". self.i is already past that line."""
        anchor = None
        m = re.match(r"^&(\S+)\s*(.*)$", text)
        if m:
            anchor, text = m.group(1), m.group(2)
        if text == "":
            val = self.child(parent_indent, False)
        elif text[0] in "|>":
            val = self.block_scalar(parent_indent)
        elif text[0] == "*":
            val = self.anchors.get(text[1:].strip())
        elif text[0] in "[{":
            joined = self.join_flow(text)
            try:
                val = _flow_value(joined, 0)[0]
            except Exception:
                val = joined
        elif text[0] in "\"'":
            val = _scalar(text)
        else:
            parts = [text]
            while self.i < len(self.L) and self.L[self.i][0] > parent_indent:
                parts.append(self.L[self.i][1])
                self.i += 1
            val = _scalar(" ".join(parts))
        if anchor:
            self.anchors[anchor] = val
        return val


def _prep_lines(text: str) -> list:
    lines: list = []
    for raw in text.splitlines():
        s = raw.strip()
        if s == "---" or s.startswith("--- "):
            if lines:
                break
            continue
        if s == "...":
            break
        if s.startswith("%") and not lines:
            continue
        body = _strip_comment(raw.replace("\t", "  ")).rstrip()
        if body.strip():
            lines.append([len(body) - len(body.lstrip(" ")), body.strip()])
    return lines


def parse_yaml(text: str) -> Any:
    """Parse the first YAML document. Raises on hard failure; callers catch."""
    lines = _prep_lines(text)
    if not lines:
        return {}
    return _Parser(lines).parse_node()


# ---------------------------------------------------------------------------
# Workflow model
# ---------------------------------------------------------------------------


def _as_list(v: Any) -> list:
    if v is None or isinstance(v, dict):
        return []
    if isinstance(v, list):
        return [to_s(x) for x in v if not isinstance(x, (dict, list))]
    return [to_s(v)]


@dataclass
class EventSpec:
    """One trigger event and its filters. Empty lists mean "not specified"."""

    name: str
    paths: list = field(default_factory=list)
    paths_ignore: list = field(default_factory=list)
    branches: list = field(default_factory=list)
    branches_ignore: list = field(default_factory=list)
    types: list = field(default_factory=list)

    @property
    def path_filtered(self) -> bool:
        return bool(self.paths or self.paths_ignore)

    @property
    def branch_filtered(self) -> bool:
        return bool(self.branches or self.branches_ignore)

    @property
    def filtered(self) -> bool:
        return self.path_filtered or self.branch_filtered

    def filter_summary(self) -> str:
        bits = []
        for label, vals in (
            ("paths", self.paths),
            ("paths-ignore", self.paths_ignore),
            ("branches", self.branches),
            ("branches-ignore", self.branches_ignore),
        ):
            if vals:
                bits.append(f"{label}: {', '.join(vals)}")
        return "; ".join(bits)


@dataclass
class Combo:
    values: dict  # axis name -> value text, declared axis order then include extras
    extras: list = field(default_factory=list)  # keys added by an include entry


@dataclass
class Matrix:
    axes: dict = field(default_factory=dict)  # axis -> list of value text
    include: list = field(default_factory=list)  # list of dict(key -> value text)
    exclude: list = field(default_factory=list)
    dynamic: bool = False  # any axis, include or exclude is an expression

    @property
    def empty(self) -> bool:
        return not self.axes and not self.include and not self.dynamic

    def combos(self) -> list:
        """Expand the static matrix: cartesian axes, minus exclude, plus include."""
        base: list = []
        if self.axes:
            names = list(self.axes)
            base = [dict(zip(names, vals)) for vals in product(*self.axes.values())]
        base = [c for c in base if not any(_covers(c, e) for e in self.exclude)]
        out = [Combo(c) for c in base]
        for inc in self.include:
            axis_part = {k: v for k, v in inc.items() if k in self.axes}
            extra_keys = [k for k in inc if k not in self.axes]
            targets = [cb for cb in out[: len(base)] if _covers(cb.values, axis_part)]
            if targets:
                for cb in targets:
                    for k in extra_keys:
                        if k not in cb.values:
                            cb.values[k] = inc[k]
                            cb.extras.append(k)
            else:
                out.append(Combo(dict(inc)))
        return out


def _covers(combo: dict, entry: dict) -> bool:
    return all(k in combo and combo[k] == v for k, v in entry.items())


def _entry_dict(d: Any) -> dict:
    return {str(k): to_s(v) for k, v in d.items()} if isinstance(d, dict) else {}


def parse_matrix(m: Any) -> Optional[Matrix]:
    if m is None:
        return None
    if not isinstance(m, dict):
        return Matrix(dynamic=True)  # "matrix: ${{ fromJSON(...) }}"
    mx = Matrix()
    for key, val in m.items():
        if key in ("include", "exclude"):
            if isinstance(val, list):
                entries = [_entry_dict(x) for x in val if isinstance(x, dict)]
                if len(entries) != len(val) or any(_EXPR_RE.search(to_s(x)) for x in val):
                    mx.dynamic = True
                getattr(mx, key).extend(e for e in entries if e)
            else:
                mx.dynamic = True
        elif isinstance(val, list):
            mx.axes[key] = [to_s(x) for x in val]
            if any(isinstance(x, (dict, list)) or _EXPR_RE.search(to_s(x)) for x in val):
                mx.dynamic = True
        else:
            mx.axes[key] = []
            mx.dynamic = True
    return mx


@dataclass
class Job:
    id: str
    workflow: str  # workflow file path relative to the repo root
    name: Optional[str] = None
    uses: Optional[str] = None
    if_: Optional[str] = None
    matrix: Optional[Matrix] = None
    needs: list = field(default_factory=list)


@dataclass
class Workflow:
    path: str  # relative to the repo root, forward slashes
    name: Optional[str] = None
    triggers: dict = field(default_factory=dict)  # event name -> EventSpec
    jobs: list = field(default_factory=list)
    error: Optional[str] = None

    def has_event(self, event: str) -> bool:
        return event in self.triggers

    def eligible_events(self) -> list:
        return [e for e in self.triggers if e in ELIGIBLE_EVENTS]


def parse_triggers(on: Any) -> dict:
    out: dict = {}
    if isinstance(on, str):
        out[on] = EventSpec(on)
    elif isinstance(on, list):
        for e in on:
            if not isinstance(e, (dict, list)):
                out[to_s(e)] = EventSpec(to_s(e))
    elif isinstance(on, dict):
        for event, cfg in on.items():
            spec = EventSpec(event)
            if isinstance(cfg, dict):
                spec.paths = _as_list(cfg.get("paths"))
                spec.paths_ignore = _as_list(cfg.get("paths-ignore"))
                spec.branches = _as_list(cfg.get("branches"))
                spec.branches_ignore = _as_list(cfg.get("branches-ignore"))
                spec.types = _as_list(cfg.get("types"))
            out[event] = spec
    return out


def parse_workflow_text(text: str, relpath: str) -> Workflow:
    wf = Workflow(path=relpath)
    try:
        data = parse_yaml(text)
    except Exception as exc:  # unknown constructs must never crash a scan
        wf.error = f"{type(exc).__name__}: {exc}"
        return wf
    if not isinstance(data, dict):
        wf.error = "top level is not a mapping"
        return wf
    if data.get("name") is not None:
        wf.name = to_s(data["name"])
    wf.triggers = parse_triggers(data["on"] if "on" in data else data.get(True))
    jobs = data.get("jobs")
    for jid, body in (jobs.items() if isinstance(jobs, dict) else []):
        if not isinstance(body, dict):
            continue
        strategy = body.get("strategy")
        matrix = parse_matrix(strategy.get("matrix")) if isinstance(strategy, dict) else None
        if matrix is not None and matrix.empty:
            matrix = None
        needs = body.get("needs")
        wf.jobs.append(
            Job(
                id=str(jid),
                workflow=relpath,
                name=to_s(body["name"]) if body.get("name") is not None else None,
                uses=to_s(body["uses"]) if body.get("uses") is not None else None,
                if_=to_s(body["if"]) if body.get("if") is not None else None,
                matrix=matrix,
                needs=_as_list(needs),
            )
        )
    return wf


def resolve_base(path: str):
    """Return (repo_base, [workflow file paths]) for a repo root or a workflows dir."""
    path = os.path.abspath(path)
    wdir = os.path.join(path, ".github", "workflows")
    if not os.path.isdir(wdir):
        if os.path.basename(path) == "workflows" and os.path.isdir(path):
            wdir = path
            path = os.path.dirname(os.path.dirname(path))
        else:
            return path, []
    files = sorted(
        os.path.join(wdir, f)
        for f in os.listdir(wdir)
        if f.endswith((".yml", ".yaml")) and os.path.isfile(os.path.join(wdir, f))
    )
    return path, files


def load_workflow(base: str, full: str) -> Workflow:
    rel = os.path.relpath(full, base).replace(os.sep, "/")
    try:
        with open(full, encoding="utf-8", errors="replace") as fh:
            return parse_workflow_text(fh.read(), rel)
    except OSError as exc:
        return Workflow(path=rel, error=f"cannot read: {exc}")


# ---------------------------------------------------------------------------
# Check-name derivation
#
# Names are built as templates. Any "${{ ... }}" left in a finished template is
# an expression we cannot evaluate, which turns the name into an UNKNOWN
# pattern (literal text around "*") that may match a required context but is
# never declared an orphan.
# ---------------------------------------------------------------------------


@dataclass
class CheckName:
    text: str  # exact name, or a display pattern such as "deploy (*)"
    unknown: bool
    regex: Optional[Any]  # compiled pattern for unknown names, else None
    workflow: str  # top level workflow whose triggers decide when it reports
    job_id: str  # top level job id
    source: str  # provenance, e.g. ".github/workflows/ci.yml:test"
    conditional: bool = False  # a job in the chain has an "if"

    def matches(self, context: str) -> bool:
        if self.unknown:
            return bool(self.regex.fullmatch(context))
        return self.text == context


def make_check_name(template: str, workflow: str, job_id: str, source: str, cond: bool) -> CheckName:
    if "${{" not in template:
        return CheckName(template, False, None, workflow, job_id, source, cond)
    parts = _EXPR_RE.split(template)
    regex = re.compile(".*".join(re.escape(p) for p in parts), re.S)
    return CheckName(_EXPR_RE.sub("*", template), True, regex, workflow, job_id, source, cond)


_MATRIX_EXPR_RE = re.compile(
    r"""\$\{\{\s*matrix(?:\.([\w-]+)|\[\s*['"]([^'"]+)['"]\s*\])\s*\}\}"""
)


def substitute_matrix(template: str, values: dict) -> str:
    def rep(m):
        key = m.group(1) or m.group(2)
        return values[key] if key in values else m.group(0)

    return _MATRIX_EXPR_RE.sub(rep, template)


def job_templates(job: Job) -> list:
    """Name templates this job reports itself, before reusable workflow prefixing."""
    base = job.name if job.name else job.id
    mx = job.matrix
    if mx is None:
        return [base]
    refs_matrix = bool(_MATRIX_EXPR_RE.search(base)) if job.name else False
    if mx.dynamic:
        if job.name:
            return [base]  # matrix refs stay unresolved, so the name is a pattern
        return [f"{job.id} (${{{{ matrix }}}})"]
    combos = mx.combos()
    out: list = []
    for cb in combos:
        if job.name and refs_matrix:
            out.append(substitute_matrix(base, cb.values))
        elif job.name:
            out.append(base)
        else:
            out.append(f"{job.id} ({', '.join(cb.values.values())})")
            if cb.extras:  # unsure whether include-only keys show in the default name
                plain = [v for k, v in cb.values.items() if k not in cb.extras]
                out.append(f"{job.id} ({', '.join(plain)})")
    return list(dict.fromkeys(out))


class _Ctx:
    def __init__(self, base: str):
        self.base = base
        self.cache: dict = {}
        self.warnings: list = []

    def workflow(self, rel: str) -> Optional[Workflow]:
        if rel not in self.cache:
            full = os.path.join(self.base, rel)
            self.cache[rel] = load_workflow(self.base, full) if os.path.isfile(full) else None
        return self.cache[rel]


def _expand(job: Job, ctx: _Ctx, stack: tuple) -> list:
    """List of (template, source, conditional) names a job reports."""
    own = job_templates(job)
    cond = bool(job.if_)
    src = f"{job.workflow}:{job.id}"
    if not job.uses:
        return [(t, src, cond) for t in own]
    ref = job.uses
    local = ref.startswith("./") and "@" not in ref
    callee = None
    if local:
        rel = os.path.normpath(ref[2:]).replace(os.sep, "/")
        callee = ctx.workflow(rel)
        if callee is None:
            ctx.warnings.append(f"{src}: local reusable workflow not found: {ref}")
        elif rel in stack or callee.error:
            if callee.error:
                ctx.warnings.append(f"{rel}: {callee.error}")
            callee = None
    if callee is None:
        return [(f"{t} / ${{{{ reusable }}}}", src, cond) for t in own]
    out: list = []
    for cjob in callee.jobs:
        for ct, csrc, ccond in _expand(cjob, ctx, stack + (callee.path,)):
            for t in own:
                out.append((f"{t} / {ct}", f"{src} -> {csrc}", cond or ccond))
    return out


@dataclass
class Repo:
    base: str
    workflows: list = field(default_factory=list)
    names: list = field(default_factory=list)  # CheckName for every top level job
    warnings: list = field(default_factory=list)


def derive_names(wf: Workflow, ctx: _Ctx) -> list:
    out: list = []
    for job in wf.jobs:
        seen = set()
        for tmpl, src, cond in _expand(job, ctx, (wf.path,)):
            if (tmpl, src) in seen:
                continue
            seen.add((tmpl, src))
            out.append(make_check_name(tmpl, wf.path, job.id, src, cond))
    return out


def load_repo(path: str) -> Repo:
    """Discover, parse and name every workflow under PATH. Never raises on bad YAML."""
    base, files = resolve_base(path)
    ctx = _Ctx(base)
    repo = Repo(base=base)
    for full in files:
        wf = load_workflow(base, full)
        ctx.cache[wf.path] = wf
        repo.workflows.append(wf)
        if wf.error:
            repo.warnings.append(f"{wf.path}: {wf.error}")
    for wf in repo.workflows:
        repo.names.extend(derive_names(wf, ctx))
    repo.warnings.extend(ctx.warnings)
    return repo


# ---------------------------------------------------------------------------
# Required-context loading
#
# Accepted JSON shapes:
#   classic protection  {"required_status_checks": {"contexts": [...], "checks": [...]}}
#   rules / branches    [{"type": "required_status_checks", "parameters": {...}},
#                        {"type": "merge_queue", ...}]  (also {"rules": [...]})
#   plain list          ["ci", "lint"]
#   contexts dict       {"contexts": [...]}
# ---------------------------------------------------------------------------

ACTIONS_APP_ID = 15368  # the GitHub Actions app


@dataclass
class Required:
    context: str
    app_id: Optional[int] = None  # app_id / integration_id pin, None or -1 means any source
    sources: list = field(default_factory=list)  # where the requirement came from

    @property
    def pinned(self) -> bool:
        return self.app_id not in (None, -1)


@dataclass
class RequiredSet:
    items: dict = field(default_factory=dict)  # context -> Required, insertion ordered
    merge_queue: bool = False

    def add(self, context: Any, app_id: Any, source: str) -> None:
        if not isinstance(context, str) or not context.strip():
            return
        app = app_id if isinstance(app_id, int) and not isinstance(app_id, bool) else None
        req = self.items.get(context)
        if req is None:
            req = self.items[context] = Required(context, app, [])
        elif req.app_id in (None, -1) and app not in (None, -1):
            req.app_id = app
        if source not in req.sources:
            req.sources.append(source)


def _add_entries(entries: Any, rs: RequiredSet, source: str) -> None:
    if entries is None:
        return
    if not isinstance(entries, list):
        raise ValueError(f"{source}: expected a list of checks, got {type(entries).__name__}")
    for e in entries:
        if isinstance(e, str):
            rs.add(e, None, source)
        elif isinstance(e, dict):
            rs.add(e.get("context"), e.get("app_id", e.get("integration_id")), source)
        else:
            raise ValueError(f"{source}: unexpected check entry {to_s(e)!r}")


def _load_rule(rule: dict, rs: RequiredSet, source: str) -> None:
    kind = rule.get("type")
    if kind == "required_status_checks":
        params = rule.get("parameters")
        if isinstance(params, dict):
            _add_entries(params.get("required_status_checks"), rs, source)
    elif kind == "merge_queue":
        rs.merge_queue = True


def _load_dict(d: dict, rs: RequiredSet, source: str) -> bool:
    """Load one object. Returns False when it has none of the known keys."""
    known = False
    if "type" in d:
        _load_rule(d, rs, source)
        known = True
    if "required_status_checks" in d:
        known = True
        inner = d["required_status_checks"]
        if isinstance(inner, dict):
            _load_dict(inner, rs, source)
        else:
            _add_entries(inner, rs, source)
    for key in ("contexts", "checks"):
        if key in d:
            known = True
            _add_entries(d[key], rs, source)
    if "rules" in d:
        known = True
        rules = d["rules"]
        if not isinstance(rules, list):
            raise ValueError(f"{source}: rules must be a list")
        for rule in rules:
            if isinstance(rule, dict):
                _load_rule(rule, rs, source)
    return known


def load_required_data(data: Any, rs: RequiredSet, source: str) -> None:
    """Merge one parsed JSON document into RS. Raises ValueError on an unknown shape."""
    if isinstance(data, list):
        for e in data:
            if isinstance(e, str):
                rs.add(e, None, source)
            elif isinstance(e, dict):
                if "type" in e:
                    _load_rule(e, rs, source)
                elif "context" in e:
                    rs.add(e.get("context"), e.get("app_id", e.get("integration_id")), source)
                elif not _load_dict(e, rs, source):
                    raise ValueError(f"{source}: unrecognized entry in required-checks list")
            else:
                raise ValueError(f"{source}: unexpected list entry {to_s(e)!r}")
    elif isinstance(data, dict):
        if not _load_dict(data, rs, source):
            raise ValueError(
                f"{source}: unrecognized required-checks JSON (expected required_status_checks, "
                "contexts, checks or rules)"
            )
    else:
        raise ValueError(f"{source}: required-checks JSON must be an object or a list")


def load_required_file(path: str, rs: RequiredSet) -> None:
    try:
        if path == "-":
            raw = sys.stdin.read()
        else:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from None
    load_required_data(data, rs, "stdin" if path == "-" else path)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
FAILING = ("CRITICAL", "HIGH", "MEDIUM")
# Events that attach a workflow's checks to a pull request head commit.
REPORT_EVENTS = tuple(e for e in ELIGIBLE_EVENTS if e != "merge_group")


@dataclass
class Finding:
    rule: str
    severity: str
    context: str
    message: str
    required_by: list = field(default_factory=list)
    locations: list = field(default_factory=list)
    hints: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "context": self.context,
            "message": self.message,
            "required_by": self.required_by,
            "locations": self.locations,
            "hints": self.hints,
        }


def workflow_status(wf: Workflow) -> tuple:
    """Classify whether a workflow can report on a PR: ok, wrong, filtered or stale."""
    if wf.error:
        return "ok", ""  # cannot judge an unparsed workflow, stay quiet
    if not wf.eligible_events():
        evs = ", ".join(wf.triggers) or "none found"
        return "wrong", f"triggers: {evs}; none attaches checks to a pull request"
    specs = [wf.triggers[e] for e in REPORT_EVENTS if e in wf.triggers]
    if not specs:
        return "wrong", "only merge_group, which never reports on a pull request head commit"
    usable = [s for s in specs if not s.filtered]
    if not usable:
        return "filtered", "; ".join(f"{s.name} {s.filter_summary()}" for s in specs)
    if all(
        s.name in ("pull_request", "pull_request_target") and s.types and "synchronize" not in s.types
        for s in usable
    ):
        bits = ", ".join(f"{s.name} types: [{', '.join(s.types)}]" for s in usable)
        return "stale", f"{bits}; synchronize missing, new commits never re-run it"
    return "ok", ""


def _matrix_base_hint(repo: Repo, context: str) -> list:
    hints = []
    for wf in repo.workflows:
        for job in wf.jobs:
            if job.matrix is None or context not in (job.id, job.name):
                continue
            prefix = f"{wf.path}:{job.id}"
            derived = [
                cn.text
                for cn in repo.names
                if cn.source == prefix or cn.source.startswith(prefix + " ->")
            ]
            derived = list(dict.fromkeys(derived))
            shown = ", ".join(f'"{d}"' for d in derived[:6])
            more = f" and {len(derived) - 6} more" if len(derived) > 6 else ""
            hints.append(
                f'"{context}" is the base name of matrix job {prefix}. A matrix job reports one '
                f"check per combination ({shown}{more}) and never the bare base name. "
                "Require the expanded names."
            )
    return hints


def audit(repo: Repo, rs: RequiredSet, allow=(), merge_queue: bool = False) -> list:
    allow = set(allow)
    wf_by_path = {wf.path: wf for wf in repo.workflows}
    findings: list = []
    candidates = list(dict.fromkeys(cn.text for cn in repo.names))
    lowered = {c.lower(): c for c in candidates}

    for r, req in rs.items.items():
        by = list(req.sources)
        exact = [cn for cn in repo.names if not cn.unknown and cn.text == r]
        unk = [cn for cn in repo.names if cn.unknown and cn.matches(r)]
        reporters = exact + unk

        if not reporters:
            if r in allow:
                findings.append(
                    Finding("ALLOWED", "INFO", r, f'required check "{r}" is allowlisted with --allow; not verified', by)
                )
            elif req.pinned and req.app_id != ACTIONS_APP_ID:
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "INFO",
                        r,
                        f'required check "{r}" is pinned to app id {req.app_id}, not GitHub Actions; '
                        "no workflow here reports it and it cannot be verified offline",
                        by,
                    )
                )
            else:
                hints = []
                near = difflib.get_close_matches(r.lower(), list(lowered), n=3, cutoff=0.45)
                if near:
                    hints.append("nearest derived names: " + ", ".join(f'"{lowered[n]}"' for n in near))
                if r.lower() in lowered:
                    hints.append(f'a derived name differs only by case: "{lowered[r.lower()]}"')
                hints.extend(_matrix_base_hint(repo, r))
                if not near and not repo.names:
                    hints.append("no check names could be derived from the workflows")
                findings.append(
                    Finding(
                        "ORPHAN",
                        "CRITICAL",
                        r,
                        f'required check "{r}" matches no job, so every PR waits on '
                        '"Expected - Waiting for status to be reported" forever',
                        by,
                        [],
                        hints,
                    )
                )
            continue

        if not exact:
            findings.append(
                Finding(
                    "UNKNOWN",
                    "INFO",
                    r,
                    f'required check "{r}" may come from a dynamic name; the expression cannot be evaluated offline',
                    by,
                    [f'{cn.source} (pattern "{cn.text}")' for cn in unk],
                )
            )

        paths = list(dict.fromkeys(cn.workflow for cn in reporters))
        status = {p: workflow_status(wf_by_path[p]) for p in paths if p in wf_by_path}
        if status and not any(st == "ok" for st, _ in status.values()):
            titles = {
                "wrong": ("WRONG-EVENT", "is reported only by workflows with no event that reports on a pull request"),
                "filtered": (
                    "FILTERED",
                    "is reported only by path or branch filtered workflows; a PR that misses the "
                    "filter leaves it Pending forever",
                ),
                "stale": (
                    "STALE-TYPES",
                    "is reported only by workflows whose pull_request types omit synchronize",
                ),
            }
            for st, (rule, text) in titles.items():
                group = [p for p, (s, _) in status.items() if s == st]
                if not group:
                    continue
                findings.append(
                    Finding(
                        rule,
                        "HIGH",
                        r,
                        f'required check "{r}" {text}',
                        by,
                        [cn.source for cn in reporters if cn.workflow in group],
                        [f"{p}: {status[p][1]}" for p in group],
                    )
                )

        if merge_queue and not any(
            wf_by_path[p].has_event("merge_group") for p in paths if p in wf_by_path
        ):
            findings.append(
                Finding(
                    "NO-MERGE-GROUP",
                    "HIGH",
                    r,
                    f'merge queue is on but no workflow reporting "{r}" triggers on merge_group, '
                    "so queued PRs never get the check",
                    by,
                    [cn.source for cn in reporters],
                    ["add merge_group: to the on: block of " + ", ".join(paths)],
                )
            )

    by_text: dict = {}
    for cn in repo.names:
        if not cn.unknown:
            by_text.setdefault(cn.text, []).append(cn)
    for text, cns in by_text.items():
        sources = list(dict.fromkeys(cn.source for cn in cns))
        if len(sources) < 2:
            continue
        note = " (required)" if text in rs.items else ""
        findings.append(
            Finding(
                "DUPLICATE",
                "MEDIUM",
                text,
                f'check name "{text}"{note} is reported by {len(sources)} distinct jobs; '
                "their results collapse into one status",
                list(rs.items[text].sources) if text in rs.items else [],
                sources,
            )
        )

    unrequired: dict = {}
    for cn in repo.names:
        wf = wf_by_path.get(cn.workflow)
        if cn.unknown or wf is None or not any(wf.has_event(e) for e in PR_EVENTS):
            continue
        if cn.text in rs.items or cn.text in allow:
            continue
        unrequired.setdefault(cn.source, []).append(cn.text)
    for source, texts in unrequired.items():
        texts = list(dict.fromkeys(texts))
        findings.append(
            Finding(
                "UNREQUIRED",
                "LOW",
                ", ".join(texts),
                f"{len(texts)} pull request check(s) not in the required set: " + ", ".join(f'"{t}"' for t in texts),
                [],
                [source],
            )
        )

    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: order[f.severity])  # stable: keeps discovery order inside a level
    return findings


def exit_code(findings: list, strict: bool) -> int:
    bad = FAILING + (("LOW",) if strict else ())
    return 1 if any(f.severity in bad for f in findings) else 0


def counts(findings: list) -> dict:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _clip(s: str, n: int = 90) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def render_human(repo: Repo, rs: RequiredSet, findings: list, merge_queue: bool, strict: bool, quiet: bool) -> str:
    out: list = []
    cnt = counts(findings)
    failed = exit_code(findings, strict) == 1
    if not quiet:
        dyn = sum(1 for cn in repo.names if cn.unknown)
        srcs = list(dict.fromkeys(s for r in rs.items.values() for s in r.sources)) or ["none"]
        shown = os.path.relpath(repo.base)
        out.append(f"orphancheck {__version__}: {shown}")
        out.append(f"workflows: {len(repo.workflows)}, derived check names: {len(repo.names)} ({dyn} dynamic)")
        out.append(
            f"required: {len(rs.items)} context(s) from {', '.join(srcs)}; "
            f"merge queue: {'on' if merge_queue else 'off'}"
        )
        for w in repo.warnings:
            out.append(f"note: {w}")
        out.append("")
    for sev in SEVERITIES:
        group = [f for f in findings if f.severity == sev]
        if not group or (quiet and sev == "INFO"):
            continue
        out.append(f"{sev} ({len(group)})" + (" (info, never fails)" if sev == "INFO" else ""))
        for f in group:
            out.append(f"  [{f.rule}] {_clip(f.context)}")
            out.append(f"    {f.message}")
            for h in f.hints:
                out.append(f"    hint: {h}")
            for loc in f.locations:
                out.append(f"    at: {loc}")
            if f.required_by:
                out.append(f"    required by: {', '.join(f.required_by)}")
        out.append("")
    parts = ", ".join(f"{cnt[s]} {s}" for s in SEVERITIES)
    out.append(f"summary: {parts}")
    verdict = "FINDINGS" if failed else "CLEAN"
    if not failed and cnt["LOW"] and not strict:
        verdict += " (LOW findings only fail with --strict)"
    out.append(f"verdict: {verdict}")
    return "\n".join(out)


def render_json(repo: Repo, rs: RequiredSet, findings: list, merge_queue: bool, strict: bool) -> str:
    code = exit_code(findings, strict)
    doc = {
        "tool": "orphancheck",
        "version": __version__,
        "path": repo.base,
        "merge_queue": merge_queue,
        "strict": strict,
        "verdict": "FINDINGS" if code else "CLEAN",
        "exit_code": code,
        "counts": counts(findings),
        "required": [
            {"context": r.context, "app_id": r.app_id, "sources": r.sources} for r in rs.items.values()
        ],
        "check_names": [
            {"name": cn.text, "dynamic": cn.unknown, "workflow": cn.workflow, "source": cn.source}
            for cn in repo.names
        ],
        "findings": [f.as_dict() for f in findings],
        "warnings": repo.warnings,
    }
    return json.dumps(doc, indent=2)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class _Usage(Exception):
    pass


def _load_repo_checked(path: str) -> Repo:
    if not os.path.isdir(path):
        raise _Usage(f"not a directory: {path}")
    repo = load_repo(path)
    if not repo.workflows:
        raise _Usage(f"no workflow files found under {os.path.join(repo.base, '.github', 'workflows')}")
    return repo


def cmd_scan(args: argparse.Namespace) -> int:
    rs = RequiredSet()
    for path in args.required or []:
        try:
            load_required_file(path, rs)
        except ValueError as exc:
            raise _Usage(str(exc)) from None
    for name in args.require or []:
        rs.add(name, None, "--require")
    if not args.required and not args.require:
        raise _Usage("scan needs a required-checks source: --required FILE and/or --require NAME")
    repo = _load_repo_checked(args.path)
    merge_queue = rs.merge_queue or args.merge_queue
    findings = audit(repo, rs, args.allow or [], merge_queue)
    if args.json:
        print(render_json(repo, rs, findings, merge_queue, args.strict))
    else:
        print(render_human(repo, rs, findings, merge_queue, args.strict, args.quiet))
    return exit_code(findings, args.strict)


def cmd_names(args: argparse.Namespace) -> int:
    repo = _load_repo_checked(args.path)
    wf_by_path = {wf.path: wf for wf in repo.workflows}
    rows = []
    for cn in repo.names:
        events = wf_by_path[cn.workflow].eligible_events()
        rows.append({"name": cn.text, "dynamic": cn.unknown, "source": cn.source, "events": events})
    if args.json:
        print(json.dumps({"path": repo.base, "names": rows, "warnings": repo.warnings}, indent=2))
    else:
        for row in rows:
            tag = " (dynamic)" if row["dynamic"] else ""
            print(f"{row['name']}{tag}\t{row['source']}\t{','.join(row['events']) or '-'}")
        for w in repo.warnings:
            print(f"note: {w}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="orphancheck",
        description="Audit required status checks against the workflows that report them.",
        epilog="exit codes: 0 clean, 1 findings (MEDIUM or above, LOW with --strict), 2 usage error",
    )
    p.add_argument("--version", action="version", version=f"orphancheck {__version__}")
    sub = p.add_subparsers(dest="command", metavar="{scan,names}")
    sub.required = True

    s = sub.add_parser("scan", help="join required checks to derived job check names")
    s.add_argument("path", nargs="?", default=".", metavar="PATH", help="repo root or workflows dir (default .)")
    s.add_argument("--required", action="append", metavar="FILE", help="required-checks JSON, or - for stdin; repeatable")
    s.add_argument("--require", action="append", metavar="NAME", help="required check name; repeatable")
    s.add_argument("--allow", action="append", metavar="NAME", help="required name to treat as allowed when no job reports it; repeatable")
    s.add_argument("--merge-queue", action="store_true", help="treat the branch as using a merge queue")
    s.add_argument("--json", action="store_true", help="machine readable output")
    s.add_argument("--quiet", action="store_true", help="findings and verdict only, no header or info")
    s.add_argument("--strict", action="store_true", help="LOW findings also fail the run")
    s.set_defaults(func=cmd_scan)

    n = sub.add_parser("names", help="list the check names the workflows derive")
    n.add_argument("path", nargs="?", default=".", metavar="PATH", help="repo root or workflows dir (default .)")
    n.add_argument("--json", action="store_true", help="machine readable output")
    n.set_defaults(func=cmd_names)
    return p


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)  # argparse exits 2 on usage errors
    try:
        return args.func(args)
    except _Usage as exc:
        print(f"orphancheck: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
