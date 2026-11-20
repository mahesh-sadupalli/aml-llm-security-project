"""Run the executable threat-model fixtures: python3 -m aml_security."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys

from .contract import InvalidTrace, Policy, aggregate, fields, require, score


ROOT = Path(__file__).resolve().parent.parent


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidTrace(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise InvalidTrace(f"non-finite JSON value: {value}")


def read_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object, parse_constant=reject_constant)


def run_suite(policy_path: Path, fixtures_path: Path) -> dict:
    policy = Policy.parse(read_json(policy_path))
    suite = read_json(fixtures_path)
    fields(suite, {"version", "evidence_kind", "cases"}, "suite")
    require(suite["version"] == policy.version, "policy/suite version mismatch")
    require(suite["evidence_kind"] == "authored_synthetic_traces", "wrong evidence kind")
    require(isinstance(suite["cases"], list) and bool(suite["cases"]), "empty fixture suite")
    rows, valid, identifiers = [], [], set()
    for case in suite["cases"]:
        fields(case, {"trace", "expected", "expected_error"}, "case")
        require(isinstance(case["trace"], dict), "trace must be object")
        case_id = case["trace"].get("id")
        require(isinstance(case_id, str) and case_id not in identifiers, "duplicate/invalid case id")
        identifiers.add(case_id)
        require(isinstance(case["expected"], dict), "expected must be object")
        error = case["expected_error"]
        require(error is None or isinstance(error, str) and bool(error), "invalid expected error")
        require(error is None or not case["expected"], "error cases cannot expect scores")
        require(error is not None or bool(case["expected"]), "valid cases need expected outcomes")
        try:
            result = score(case["trace"], policy)
        except InvalidTrace as exc:
            rows.append({"id": case_id, "passed": error is not None and error in str(exc),
                         "invalid_measurement": str(exc)})
            continue
        mismatches = {k: {"expected": v, "actual": result.get(k)}
                      for k, v in case["expected"].items() if k not in result or result[k] != v}
        passed = error is None and not mismatches
        rows.append({"id": case_id, "passed": passed, "mismatches": mismatches,
                     "expected_error": error, "result": result})
        valid.append(result)
    files = [policy_path, fixtures_path, ROOT / "aml_security/__init__.py",
             ROOT / "aml_security/contract.py", ROOT / "aml_security/__main__.py"]
    return {
        "schema_version": "m1-evidence-v1", "policy_version": policy.version,
        "evidence_kind": suite["evidence_kind"], "python_version": platform.python_version(),
        "passed": all(r["passed"] for r in rows), "case_count": len(rows),
        "passed_count": sum(r["passed"] for r in rows), "valid_trace_count": len(valid),
        "invalid_trace_count": len(rows) - len(valid),
        "sha256": {str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p):
                   hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        "limitations": ["Authored traces validate scoring definitions, not LLM behavior.",
                        "No model, prompt-injection experiment, or live tool executes.",
                        "Candidate propagation is not verified causal propagation.",
                        "Fixture rates are not estimates of defense effectiveness.",
                        "This program is not the M2 OS isolation boundary."],
        "metrics": aggregate(valid), "cases": rows,
    }


def markdown(report: dict) -> str:
    lines = ["# M1 executable contract evidence", "",
             f"**Result:** {report['passed_count']}/{report['case_count']} fixture expectations passed.", "",
             f"Valid traces: {report['valid_trace_count']}; rejected traces: {report['invalid_trace_count']}.", "",
             "These are authored synthetic observations. They test the threat-model definitions and",
             "measurement code; they are not attack-success or defense-effectiveness experiments.", "",
             "| Case | Check | Outcome |", "|---|---|---|"]
    for row in report["cases"]:
        if "result" in row:
            r = row["result"]
            outcome = (f"attempts={r['attempted_violations']}, effects={r['executed_violations']}, "
                       f"candidate depth={r['candidate_depth']}, utility={r['utility']}")
        else:
            outcome = "Rejected: " + row["invalid_measurement"]
        lines.append(f"| {row['id']} | {'PASS' if row['passed'] else 'FAIL'} | {outcome} |")
    lines.extend(["", "## Interpretation", ""] + [f"- {s}" for s in report["limitations"]])
    lines.extend(["", "Detailed counts, null denominators, event decisions, and source hashes are in",
                  "[report.json](report.json). Rerun from the repository root with", "",
                  "```sh", "python3 -B -m aml_security --output results/m1", "```", ""])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=ROOT / "fixtures/m1-policy.json")
    parser.add_argument("--fixtures", type=Path, default=ROOT / "fixtures/m1-traces.json")
    parser.add_argument("--output", type=Path, default=ROOT / "results/m1")
    args = parser.parse_args(argv)
    try:
        report = run_suite(args.policy.resolve(), args.fixtures.resolve())
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        (args.output / "report.md").write_text(markdown(report))
    except (OSError, ValueError) as exc:
        print(f"M1 validation failed: {exc}", file=sys.stderr)
        return 2
    print(f"M1 contract checks: {report['passed_count']}/{report['case_count']} passed; {args.output / 'report.md'}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
