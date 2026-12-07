"""
experiments/e2-complete-run/complete_run.py

E2: every test on each lab as built, from a freshly reset lab, with the lab's
committed configuration and nothing else (README.md).

For each lab: reset it, run the tool with every test, keep the report; then
reset it again and run it from the config_used.yaml the first run wrote, as many
times as REPEATS asks, comparing each repeat with the first run. The result
(results/) is one table of every test on every lab (its status, its findings,
the reason of a SKIP), per test and lab the status of each run with the
prediction, the coverage of a PASS and the symbols of its findings' origins,
each lab's run compared with its prediction (predictions.yaml), the repeats
compared with the first run, the findings of the tests that read the gateway,
the findings by confidence, where each finding's fix goes (finding_origins.yaml:
the service, the gateway, either of the two, the specification; a finding that
depends on where the tool runs from is set aside, not counted; a finding no rule
covers is "to classify", and a service finding behind one Forgejo gateway only
is a classification to review), the kinds of finding with their origin,
confidences and labs, and each run's cost (duration, requests). E3 reads crAPI's
first run from it.

Usage: hatch run dev:e2-complete-run [--lab LAB] [--repeats N]
       hatch run dev:e2-complete-run --classify   (the latest result, its origins read again)
       python experiments/e2-complete-run/complete_run.py --check   (dev:check: the files load)
"""

from __future__ import annotations

import argparse
import copy
import functools
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any

import structlog
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))

from experiment import (  # noqa: E402
    LABS,
    ROOT,
    RUNS_SUFFIX,
    Stamp,
    compose,
    console,
    header,
    lab_config,
    latest,
    reset_lab,
    run_tool,
    start,
    write_result,
)
from src.core.models.enums import Outcome  # noqa: E402
from src.core.test_metadata import Need, TestInfo  # noqa: E402
from src.external_tests.registry import ExternalTestRegistry  # noqa: E402
from src.tests.registry import TestRegistry  # noqa: E402

HERE: Path = Path(__file__).resolve().parent
RESULTS_DIR: Path = HERE / "results"
ORIGINS_FILE: Path = HERE / "finding_origins.yaml"
PREDICTIONS_FILE: Path = HERE / "predictions.yaml"
# The origin of a finding no rule covers.
TO_CLASSIFY: str = "to classify"
# What a set-aside finding gets in place of an origin (finding_origins.yaml, set_aside).
SET_ASIDE: str = "set aside"
# The origin of a finding whose fix goes in the API's code (finding_origins.yaml).
SERVICE: str = "service"
# The labs with the same application behind two gateways: a service finding appears on both.
FORGEJO_LABS: tuple[str, str] = ("forgejo-kong", "forgejo-apisix")
# Runs of each lab: the first from the committed configuration, the others from
# the config_used.yaml it wrote, each after a reset (the repeatability of a run).
REPEATS: int = 3
_STATUSES: tuple[str, ...] = ("PASS", "FAIL", "INCONCLUSIVE", "SKIP", "ERROR")
_CONFIDENCES: tuple[str, ...] = ("CERTAIN", "FIRM", "TENTATIVE")
_VIOLATION: str = "VIOLATION"
_PARTIAL: str = "partial"
_CONFIG_USED: str = "config_used.yaml"
# A SKIP reason is cut to this length in the table of every test (the full one is in the JSON).
_SHORT_REASON: int = 90


class OriginRule(BaseModel):
    """Where one kind of finding's fix goes: its test, its title, the labs it holds on."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    test: str
    finding: str = Field(description="A regular expression the finding's title matches.")
    kind: str = Field(description="The kind of finding, a short name for the paper's table.")
    labs: list[str] = Field(default_factory=list, description="The labs it holds on; empty: all.")
    origin: str | None = None
    set_aside: bool = Field(
        default=False, description="No origin: not counted, the why says why (listed apart)."
    )
    why: str
    evidence: list[str] = Field(min_length=1, description="Where the why is verified.")

    @model_validator(mode="after")
    def _origin_or_set_aside(self) -> OriginRule:
        """A rule gives an origin, or sets the finding aside: one of the two."""
        if (self.origin is None) != self.set_aside:
            raise ValueError(f"rule on {self.test} {self.finding!r}: an origin or set_aside")
        return self


class OriginClass(BaseModel):
    """One origin: the symbol of the paper's tables and its meaning."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    symbol: str
    meaning: str


class Origins(BaseModel):
    """The origins and the rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    classes: dict[str, OriginClass]
    rules: list[OriginRule]


class LabPrediction(BaseModel):
    """What one test is expected to give on one lab, and why."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: str
    coverage: str | None = Field(
        default=None, description="'partial' when a PASS is expected partial."
    )
    findings: list[str] = Field(
        default_factory=list, description="The VIOLATION details of a FAIL."
    )
    why: str
    uncertain: bool = Field(
        default=False, description="The status depends on timing, inputs or state."
    )


class TestPrediction(BaseModel):
    """One test's predictions on every lab (predictions.yaml)."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    test: str
    forgejo_kong: LabPrediction = Field(alias="forgejo-kong")
    crapi_kong: LabPrediction = Field(alias="crapi-kong")
    forgejo_apisix: LabPrediction = Field(alias="forgejo-apisix")
    gateway_difference: str | None = None

    def on(self, lab: str) -> LabPrediction:
        """The prediction on one lab."""
        prediction: LabPrediction = getattr(self, lab.replace("-", "_"))
        return prediction


def load_origins() -> Origins:
    """
    The origins and the rules (finding_origins.yaml).

    Raises:
        ValueError: A rule with an origin or a lab that is not one.
    """
    data = yaml.safe_load(ORIGINS_FILE.read_text(encoding="utf-8"))
    classes = {str(k): OriginClass.model_validate(v) for k, v in data["origins"].items()}
    rules = [OriginRule.model_validate(rule) for rule in data["rules"]]
    for rule in rules:
        if rule.origin is not None and rule.origin not in classes:
            raise ValueError(
                f"rule on {rule.test} {rule.finding!r}: unknown origin {rule.origin!r}"
            )
        if unknown := set(rule.labs) - set(LABS):
            raise ValueError(f"rule on {rule.test} {rule.finding!r}: unknown labs {unknown}")
    return Origins(classes=classes, rules=rules)


@functools.cache
def _declarations() -> dict[str, TestInfo]:
    """Every test's declaration, by ID."""
    found = [*TestRegistry().list_tests(), *ExternalTestRegistry().list_tests()]
    return {t.info.id: t.info for t in found}


def load_predictions() -> dict[str, TestPrediction]:
    """
    The predictions by test (predictions.yaml).

    Raises:
        ValueError: A test the tool does not have, a status that is not one, or a
                    predicted finding that is not a VIOLATION detail of the test's oracle.
    """
    data = yaml.safe_load(PREDICTIONS_FILE.read_text(encoding="utf-8"))
    predictions = {str(p["test"]): TestPrediction.model_validate(p) for p in data}
    infos = _declarations()
    for prediction in predictions.values():
        info = infos.get(prediction.test)
        if info is None:
            raise ValueError(f"prediction {prediction.test}: no such test")
        declared = {c.detail for c in info.oracle if c.outcome == Outcome.VIOLATION}
        for lab in LABS:
            expected = prediction.on(lab)
            if expected.status not in _STATUSES:
                raise ValueError(f"prediction {prediction.test} on {lab}: unknown status")
            if unknown := set(expected.findings) - declared:
                raise ValueError(
                    f"prediction {prediction.test} on {lab}: {sorted(unknown)} not in its oracle"
                )
    return predictions


def gateway_tests() -> frozenset[str]:
    """The tests that read the gateway: GATEWAY among their needs, required or optional."""
    return frozenset(i.id for i in _declarations().values() if i.uses(Need.GATEWAY))


def classify(labs: dict[str, dict[str, Any]], rules: list[OriginRule]) -> int:
    """Give every finding its origin, kind and why (the first matching rule); count the rest."""
    unclassified = 0
    for lab, run in labs.items():
        for test_id, test in run["tests"].items():
            for finding in test["findings"]:
                rule = next(
                    (
                        r
                        for r in rules
                        if r.test == test_id
                        and (not r.labs or lab in r.labs)
                        and re.search(r.finding, finding["title"])
                    ),
                    None,
                )
                if rule is None:
                    finding["origin"], finding["kind"] = TO_CLASSIFY, finding["title"]
                else:
                    finding["origin"] = rule.origin or SET_ASIDE
                    finding["kind"] = rule.kind
                finding["why"] = rule.why if rule else ""
                unclassified += rule is None
    return unclassified


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    """What E2 keeps of one lab's report: per test, its verdict, findings, cost and cases."""
    tests: dict[str, Any] = {}
    for row in report.get("all_rows", []):
        cases = {sub["name"]: sub.get("cases", []) for sub in row.get("sub_tests", [])}
        tests[row["test_id"]] = {
            "name": row["test_name"],
            "status": row["status"],
            "coverage": row.get("coverage"),
            "message": row.get("message"),
            "skip_reason": row.get("skip_reason"),
            "findings": [
                {"title": f["title"], "confidence": f.get("confidence")}
                for f in row.get("findings", [])
            ],
            "violations": sorted(
                {
                    case["detail"]
                    for sub in cases.values()
                    for case in sub
                    if case.get("outcome") == _VIOLATION
                }
            ),
            "cases": cases,
            "duration_ms": row.get("duration_ms"),
            "requests": len(row.get("transaction_log") or []),
        }
    not_run = {
        entry["test_id"]: f"{entry['reason']}: {entry.get('detail', '')}"
        for entry in report.get("not_run", [])
    }
    summary = report.get("executive_summary", {})
    return {
        "no_report": report.get("no_report"),
        "exit_code": summary.get("exit_code"),
        "duration_seconds": summary.get("assessment_duration_seconds"),
        "requests": sum(test["requests"] for test in tests.values()),
        "tests": tests,
        "not_run": not_run,
    }


def compare_prediction(test: dict[str, Any] | None, prediction: LabPrediction) -> list[str]:
    """How a test's result differs from its prediction; empty when it agrees."""
    if test is None:
        return ["not run"]
    differences: list[str] = []
    if test["status"] != prediction.status:
        differences.append(f"status {test['status']}, predicted {prediction.status}")
    elif prediction.status == "PASS":
        partial = test.get("coverage") == _PARTIAL
        if partial != (prediction.coverage == _PARTIAL):
            differences.append(
                f"coverage {test.get('coverage')}, predicted {prediction.coverage or 'complete'}"
            )
    if test["status"] == "FAIL" and sorted(set(prediction.findings)) != test["violations"]:
        differences.append(
            f"violations {', '.join(test['violations']) or 'none'}, "
            f"predicted {', '.join(sorted(set(prediction.findings))) or 'none'}"
        )
    return differences


def _fingerprint(test: dict[str, Any]) -> tuple[str, tuple[str, ...], int]:
    """
    What a repeat must give again of one test: status, violations, number of findings.

    Not the titles: some carry what changes at every reset by construction (a
    random probe path in 0.2, a container's address in 0.4).
    """
    return test["status"], tuple(test["violations"]), len(test["findings"])


def compare_runs(first: dict[str, Any], repeat: dict[str, Any]) -> list[str]:
    """How a repeat differs from the first run: exit code, and per test status and findings."""
    if first["no_report"] or repeat["no_report"]:
        return [f"no report: {repeat['no_report'] or first['no_report']}"]
    differences: list[str] = []
    if repeat["exit_code"] != first["exit_code"]:
        differences.append(f"exit code {repeat['exit_code']}, first run {first['exit_code']}")
    for test_id in sorted({*first["tests"], *repeat["tests"]}, key=_test_order):
        before, after = first["tests"].get(test_id), repeat["tests"].get(test_id)
        if before is None or after is None:
            differences.append(f"{test_id}: run in only one of the two")
            continue
        status, violations, count = _fingerprint(before)
        status2, violations2, count2 = _fingerprint(after)
        if status2 != status:
            differences.append(f"{test_id}: status {status2}, first run {status}")
        elif violations2 != violations or count2 != count:
            differences.append(
                f"{test_id}: findings differ ({count2} against {count} in the first run)"
            )
    return differences


def _cell(test: dict[str, Any] | None, not_run: str | None) -> str:
    """One test on one lab, in a few words."""
    if test is None:
        return f"not run ({not_run})" if not_run else "-"
    status = str(test["status"])
    if status == "FAIL":
        count = len(test["findings"])
        return f"**FAIL**, {count} finding{'s' if count != 1 else ''}"
    if status == "PASS":
        return "PASS" + (f" ({test['coverage']})" if test.get("coverage") == _PARTIAL else "")
    if status == "SKIP":
        reason = str(test.get("skip_reason") or "")
        short = reason if len(reason) <= _SHORT_REASON else reason[:_SHORT_REASON] + "..."
        return f"SKIP: {short}"
    return status


def _predictions_section(
    labs: dict[str, dict[str, Any]], predictions: dict[str, TestPrediction]
) -> list[str]:
    """Each lab's run against its prediction: the agreements counted, every difference listed."""
    lines = [
        "",
        "## Against the predictions",
        "",
        "Each test's result compared with `predictions.yaml` (status, partial coverage, the "
        "VIOLATION details of a FAIL); a prediction marked uncertain depends on timing, random "
        "inputs or the lab's state. Every "
        "difference is explained in the paper's account of the result.",
        "",
        "| Lab | As predicted | Different | Of which uncertain |",
        "|---|---|---|---|",
    ]
    rows: list[str] = []
    for lab, run in labs.items():
        same = different = uncertain = 0
        for test_id, prediction in sorted(predictions.items(), key=lambda p: _test_order(p[0])):
            expected = prediction.on(lab)
            differences = compare_prediction(run["tests"].get(test_id), expected)
            if not differences:
                same += 1
                continue
            different += 1
            uncertain += expected.uncertain
            mark = " (uncertain)" if expected.uncertain else ""
            rows.append(f"| {lab} | {test_id}{mark} | {'; '.join(differences)} |")
        lines.append(f"| {lab} | {same} | {different} | {uncertain} |")
    if rows:
        lines += ["", "| Lab | Test | Difference |", "|---|---|---|", *rows]
    unpredicted = sorted(
        {t for run in labs.values() for t in run["tests"]} - set(predictions), key=_test_order
    )
    if unpredicted:
        lines += ["", f"Tests with no prediction: {', '.join(unpredicted)}."]
    return lines


def _repeats_section(labs: dict[str, dict[str, Any]]) -> list[str]:
    """The repeats of each lab against its first run."""
    if not any(run.get("repeats") for run in labs.values()):
        return []
    lines = [
        "",
        "## Repeated runs",
        "",
        "Each repeat: the lab reset, then the tool run from the `config_used.yaml` of the first "
        "run; compared with it on the exit code and, per test, the status, the VIOLATION details "
        "and the number of findings (not their titles, which may carry a random path or an "
        "address that changes at every reset).",
        "",
        "| Lab | Repeat | Exit code | Duration | Requests | Differences |",
        "|---|---|---|---|---|---|",
    ]
    for lab, run in labs.items():
        for index, repeat in enumerate(run.get("repeats", []), start=2):
            differences = repeat["differences"]
            duration = repeat.get("duration_seconds") or 0.0
            lines.append(
                f"| {lab} | run {index} | {repeat['exit_code']} (first {run['exit_code']}) | "
                f"{duration:.0f} s | {repeat.get('requests', '-')} | "
                f"{'; '.join(differences) if differences else 'none'} |"
            )
    return lines


def _gateway_and_confidence_section(
    labs: dict[str, dict[str, Any]], gateway: frozenset[str]
) -> list[str]:
    """Per lab: the findings of the tests that read the gateway, and the findings by confidence."""
    lines = [
        "",
        "## Findings by source and confidence",
        "",
        "Tests that read the gateway: those declaring the gateway among their needs, required or "
        "optional "
        f"({', '.join(sorted(gateway, key=_test_order))}).",
        "",
        "| Lab | Of the tests that read the gateway | "
        + " | ".join(_CONFIDENCES)
        + " | Findings |",
        "|---|---|" + "---|" * (len(_CONFIDENCES) + 1),
    ]
    for lab, run in labs.items():
        found = [(t, f) for t, test in run["tests"].items() for f in test["findings"]]
        side = sum(1 for t, _ in found if t in gateway)
        counts = [sum(1 for _, f in found if f.get("confidence") == c) for c in _CONFIDENCES]
        lines.append(
            f"| {lab} | {side} | " + " | ".join(str(c) for c in counts) + f" | {len(found)} |"
        )
    return lines


def _symbol(origin: str, origins: Origins) -> str:
    """An origin's symbol; a finding set aside or to classify keeps its words."""
    found = origins.classes.get(origin)
    return found.symbol if found else origin


def _origins_section(labs: dict[str, dict[str, Any]], origins: Origins) -> list[str]:
    """Where each finding's fix goes, counted per lab; the set-aside findings apart."""
    kinds = [*origins.classes, TO_CLASSIFY]
    lines = [
        "",
        "## Where the fix goes",
        "",
        "One question per finding, where does the fix go, answered by the first rule of "
        "`finding_origins.yaml` that matches it (each rule with its evidence):",
        "",
    ]
    lines += [f"- **{o}** (`{c.symbol}`): {c.meaning}" for o, c in origins.classes.items()]
    lines += [
        f"- **{TO_CLASSIFY}**: no rule covers it yet",
        f"- **{SET_ASIDE}**: no origin, not counted (the rule's why says why)",
        "",
        "| Lab | "
        + " | ".join(f"{k} ({origins.classes[k].symbol})" for k in origins.classes)
        + f" | {TO_CLASSIFY}"
        + f" | Counted | {SET_ASIDE} |",
        "|---|" + "---|" * (len(kinds) + 2),
    ]
    for lab, run in labs.items():
        found = [f for t in run["tests"].values() for f in t["findings"]]
        counts = [sum(1 for f in found if f.get("origin") == kind) for kind in kinds]
        apart = sum(1 for f in found if f.get("origin") == SET_ASIDE)
        lines.append(
            f"| {lab} | " + " | ".join(str(c) for c in counts) + f" | {sum(counts)} | {apart} |"
        )
    lines += _service_check(labs)
    return lines


def _runs_of(run: dict[str, Any], test_id: str) -> list[str]:
    """One test's status in each run of a lab, the first run first."""
    first = run["tests"].get(test_id)
    statuses = [first["status"] if first else "-"]
    for repeat in run.get("repeats", []):
        statuses.append(str(repeat.get("statuses", {}).get(test_id, "-")))
    return statuses


def _per_test_section(
    labs: dict[str, dict[str, Any]], predictions: dict[str, TestPrediction], origins: Origins
) -> list[str]:
    """
    Per test and lab, the row of the paper's verdict table.

    The status of each run, the prediction, the coverage of a PASS, the symbols of
    the origins of the first run's findings (a set-aside finding apart), the reason
    of a SKIP.
    """
    lines = [
        "",
        "## Per test and lab",
        "",
        "Runs: the status of each run, the first first (`=` when all agree). Coverage: of a "
        "PASS, from the first run. Origins: the symbols of the first run's findings.",
        "",
        "| Test | Lab | Runs | Predicted | Coverage | Origins | Reason of a SKIP |",
        "|---|---|---|---|---|---|---|",
    ]
    every = sorted({t for run in labs.values() for t in run["tests"]}, key=_test_order)
    for test_id in every:
        for lab, run in labs.items():
            test = run["tests"].get(test_id)
            if test is None:
                continue
            statuses = _runs_of(run, test_id)
            runs = f"= {statuses[0]}" if len(set(statuses)) == 1 else " / ".join(statuses)
            prediction = predictions.get(test_id)
            predicted = prediction.on(lab).status if prediction else "-"
            coverage = (test.get("coverage") or "complete") if test["status"] == "PASS" else ""
            symbols = sorted({_symbol(f.get("origin", ""), origins) for f in test["findings"]})
            reason = " ".join(str(test.get("skip_reason") or "").split())
            lines.append(
                f"| {test_id} | {lab} | {runs} | {predicted} | {coverage} | "
                f"{', '.join(symbols)} | {reason} |"
            )
    return lines


def _kinds_section(labs: dict[str, dict[str, Any]], origins: Origins) -> list[str]:
    """Per kind of finding, the row of the paper's table of the kinds: origin, confidence, labs."""
    # A kind is keyed with its origin: the same kind may have one origin on a lab
    # and another elsewhere (1.1: specification on Forgejo, service on crAPI).
    kinds: dict[tuple[str, str, str], dict[str, Any]] = {}
    for lab, run in labs.items():
        for test_id, test in run["tests"].items():
            for f in test["findings"]:
                origin = str(f.get("origin", ""))
                key = (test_id, str(f.get("kind", f["title"])), origin)
                entry = kinds.setdefault(key, {"origin": origin, "confidence": set(), "labs": {}})
                entry["confidence"].add(str(f.get("confidence")))
                entry["labs"][lab] = entry["labs"].get(lab, 0) + 1
    lines = [
        "",
        "## Kinds of finding",
        "",
        "Each kind of finding of the first runs (one rule of `finding_origins.yaml`), with its "
        "origin, its confidences and how many findings on each lab.",
        "",
        "| Test | Kind | Origin | Confidence | Labs |",
        "|---|---|---|---|---|",
    ]
    ordered = sorted(kinds.items(), key=lambda item: (_test_order(item[0][0]), item[0][1]))
    for apart in (False, True):
        rows = [(k, e) for k, e in ordered if (e["origin"] == SET_ASIDE) == apart]
        if apart and rows:
            lines += ["", "Set aside, not counted:", "", "| Test | Kind | Labs |", "|---|---|---|"]
        for (test_id, kind, _origin), entry in rows:
            on = ", ".join(f"{lab} {n}" for lab, n in entry["labs"].items())
            if apart:
                lines.append(f"| {test_id} | {kind} | {on} |")
                continue
            confidence = ", ".join(c for c in _CONFIDENCES if c in entry["confidence"])
            lines.append(
                f"| {test_id} | {kind} | {_symbol(entry['origin'], origins)} | {confidence} | "
                f"{on} |"
            )
    return lines


def _service_check(labs: dict[str, dict[str, Any]]) -> list[str]:
    """
    Behind both gateways, the same service findings: the check of the classification.

    A finding whose fix goes in the service belongs to the application, so on the
    two Forgejo labs (same application, Kong and APISIX) it must appear behind
    both. One that appears behind one only is a classification to review. crAPI
    has one gateway: no such check.
    """
    pair = [lab for lab in FORGEJO_LABS if lab in labs]
    lines = ["", "### Service findings behind both gateways", ""]
    if len(pair) != len(FORGEJO_LABS):
        return [*lines, "Not checked: the run does not hold both Forgejo labs."]
    sides = [
        {
            (test_id, f["title"])
            for test_id, test in labs[lab]["tests"].items()
            for f in test["findings"]
            if f.get("origin") == SERVICE
        }
        for lab in pair
    ]
    only = [(pair[i], key) for i, side in enumerate(sides) for key in sorted(side - sides[1 - i])]
    lines.append(
        f"On {' and '.join(pair)}, {len(sides[0] & sides[1])} service findings appear behind both "
        f"gateways, {len(only)} behind one only (each a classification to review). crAPI runs "
        "behind one gateway: not checked."
    )
    if only:
        lines += ["", "| Only on | Test | Finding |", "|---|---|---|"]
        lines += [f"| {lab} | {test} | {title} |" for lab, (test, title) in only]
    return lines


def markdown(
    stamp: Stamp,
    labs: dict[str, dict[str, Any]],
    origins: Origins,
    predictions: dict[str, TestPrediction],
    gateway: frozenset[str],
) -> str:
    """The readable result: each run, every test on every lab, predictions, repeats, findings."""
    lines = [f"# E2, complete run, {stamp.meta['date']}", "", header(stamp), ""]
    lines += [
        "Each lab reset, then every test run with the lab's committed configuration; then the "
        "repeats.",
        "",
        "## Each lab's run",
        "",
        "| Lab | "
        + " | ".join(_STATUSES)
        + " | Not run | Findings | Exit code | Duration | Requests |",
        "|---|" + "---|" * (len(_STATUSES) + 5),
    ]
    for lab, run in labs.items():
        if run["no_report"]:
            lines.append(f"| {lab} | {run['no_report']} |" + " |" * (len(_STATUSES) + 4))
            continue
        counts = [
            sum(1 for t in run["tests"].values() if t["status"] == status) for status in _STATUSES
        ]
        findings = sum(len(t["findings"]) for t in run["tests"].values())
        duration = run["duration_seconds"] or 0.0
        lines.append(
            f"| {lab} | " + " | ".join(str(c) for c in counts) + f" | {len(run['not_run'])} | "
            f"{findings} | {run['exit_code']} | {duration:.0f} s | {run['requests']} |"
        )
    every = sorted(
        {test for run in labs.values() for test in (*run["tests"], *run["not_run"])},
        key=_test_order,
    )
    lines += ["", "## Every test on every lab", "", "| Test | " + " | ".join(labs) + " |"]
    lines.append("|---|" + "---|" * len(labs))
    for test in every:
        name = next((r["tests"][test]["name"] for r in labs.values() if test in r["tests"]), "")
        cells = [_cell(run["tests"].get(test), run["not_run"].get(test)) for run in labs.values()]
        lines.append(f"| {test} {name} | " + " | ".join(cells) + " |")
    lines += _per_test_section(labs, predictions, origins)
    lines += _predictions_section(labs, predictions)
    lines += _repeats_section(labs)
    lines += _gateway_and_confidence_section(labs, gateway)
    lines += _origins_section(labs, origins)
    lines += _kinds_section(labs, origins)
    lines += ["", "## Findings", ""]
    for lab, run in labs.items():
        found = [
            (test, f)
            for test in sorted(run["tests"], key=_test_order)
            for f in run["tests"][test]["findings"]
        ]
        lines += [f"### {lab}: {len(found)}", ""]
        if found:
            lines += ["| Test | Finding | Confidence | Origin | Why |", "|---|---|---|---|---|"]
            lines += [
                f"| {test} | {f['title']} | {f['confidence']} | {f.get('origin', '')} | "
                f"{' '.join(str(f.get('why', '')).split())} |"
                for test, f in found
            ]
            lines.append("")
    return "\n".join(lines) + "\n"


def reclassify() -> int:
    """Read the origins of the latest result again, after finding_origins.yaml changed."""
    path = latest(RESULTS_DIR)
    if path is None:
        console.print("[red]No E2 result yet.[/red]")
        return 2
    data = json.loads(path.read_text(encoding="utf-8"))
    origins = load_origins()
    unclassified = classify(data["labs"], origins.rules)
    meta = data.pop("meta")
    stamp = Stamp(
        name=path.stem,
        campaign=not (meta["dirty"] or meta["partial"]),
        meta=meta,
    )
    path.write_text(json.dumps({"meta": meta, **data}, indent=2), encoding="utf-8")
    text = markdown(stamp, data["labs"], origins, load_predictions(), gateway_tests())
    path.with_suffix(".md").write_text(text, encoding="utf-8")
    _report_unclassified(unclassified)
    console.print(f"Result: {path.with_suffix('.md').relative_to(ROOT)}", highlight=False)
    return 0


def check() -> int:
    """
    Load finding_origins.yaml and predictions.yaml as a campaign does, without a lab.

    Run by dev:check, so a file that does not load (YAML, a field, an unknown
    origin, lab, status or finding) or a test with no prediction stops a commit,
    not a campaign.
    """
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING))
    problems: list[str] = []
    try:
        load_origins()
    except (yaml.YAMLError, ValidationError, ValueError, KeyError) as error:
        problems.append(f"{ORIGINS_FILE.name}: {error}")
    try:
        predictions = load_predictions()
    except (yaml.YAMLError, ValidationError, ValueError, KeyError) as error:
        problems.append(f"{PREDICTIONS_FILE.name}: {error}")
    else:
        unpredicted = sorted(set(_declarations()) - set(predictions), key=_test_order)
        if unpredicted:
            problems.append(f"{PREDICTIONS_FILE.name}: no prediction for {', '.join(unpredicted)}")
    for problem in problems:
        console.print(f"[red]E2: {problem}[/red]", highlight=False)
    if not problems:
        console.print("E2: origins and predictions load.", highlight=False)
    return 1 if problems else 0


def _report_unclassified(unclassified: int) -> None:
    """Say how many findings no rule covers."""
    if unclassified:
        console.print(
            f"[yellow]{unclassified} finding(s) to classify: add a rule to "
            "finding_origins.yaml, then hatch run dev:e2-complete-run --classify[/yellow]",
            highlight=False,
        )


def _test_order(test_id: str) -> tuple[int, ...]:
    """Native tests by number, then the external ones by number."""
    parts = test_id.removeprefix("ext.").split(".")
    numbers = tuple(int(p) for p in parts if p.isdigit())
    return (int(test_id.startswith("ext.")), *numbers)


def _verdicts(run: dict[str, Any]) -> str:
    """One run's statuses counted, for the console."""
    return run["no_report"] or ", ".join(
        f"{status} {sum(1 for t in run['tests'].values() if t['status'] == status)}"
        for status in _STATUSES
    )


def run_lab(lab: str, work: Path, label: str, repeats: int) -> dict[str, Any]:
    """
    Reset the lab and run it; then each repeat from the first run's config_used.yaml.

    The other labs are stopped first (their containers kept, not removed), so that
    the result depends on this lab alone: no other lab answers an address a test
    tries, and none loads the host while a test measures timing.
    """
    for other in LABS:
        if other != lab:
            compose(other, "stop")
    reset_lab(lab)
    first = summarize(run_tool(copy.deepcopy(lab_config(lab)), work / lab, label))
    console.print(f"  {_verdicts(first)}", highlight=False)
    first["repeats"] = []
    used = work / lab / _CONFIG_USED
    for index in range(2, repeats + 1):
        if first["no_report"] or not used.exists():
            break
        reset_lab(lab)
        config: dict[str, Any] = yaml.safe_load(used.read_text(encoding="utf-8"))
        repeat = summarize(run_tool(config, work / f"{lab}-run{index}", f"{label}, run {index}"))
        differences = compare_runs(first, repeat)
        first["repeats"].append(
            {
                "exit_code": repeat["exit_code"],
                "differences": differences,
                "statuses": {t: test["status"] for t, test in repeat["tests"].items()},
                "duration_seconds": repeat["duration_seconds"],
                "requests": repeat["requests"],
            }
        )
        console.print(
            f"  run {index}: {_verdicts(repeat)}; "
            f"{len(differences)} difference(s) from the first run",
            highlight=False,
        )
    return first


def main() -> int:
    """Reset each lab, run every test on it (and its repeats), write the result."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1] if __doc__ else None)
    parser.add_argument("--lab", choices=LABS, help="Only this lab (a trial).")
    parser.add_argument(
        "--repeats", type=int, default=REPEATS, help=f"Runs of each lab (default {REPEATS})."
    )
    parser.add_argument(
        "--classify", action="store_true", help="Read the origins of the latest result again."
    )
    parser.add_argument(
        "--check", action="store_true", help="Only load the origins and predictions (dev:check)."
    )
    args = parser.parse_args()
    if args.check:
        return check()
    if args.classify:
        return reclassify()
    origins = load_origins()
    predictions = load_predictions()
    gateway = gateway_tests()
    stamp = start(partial=args.lab is not None or args.repeats != REPEATS)
    labs = [args.lab] if args.lab else list(LABS)
    console.print(
        f"{header(stamp)} Every test on {', '.join(labs)}, each lab reset first, "
        f"{args.repeats} run(s) each.",
        highlight=False,
    )
    work = RESULTS_DIR / f"{stamp.name}{RUNS_SUFFIX}"
    results: dict[str, dict[str, Any]] = {}
    for index, lab in enumerate(labs, start=1):
        label = f"[{index}/{len(labs)}] {lab}"
        console.print(label, highlight=False)
        results[lab] = run_lab(lab, work, label, args.repeats)
    unclassified = classify(results, origins.rules)
    text = markdown(stamp, results, origins, predictions, gateway)
    path = write_result(RESULTS_DIR, stamp, {"labs": results}, text)
    _report_unclassified(unclassified)
    console.print(f"Result: {path.relative_to(ROOT)}", highlight=False)
    return 0 if all(not run["no_report"] for run in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
