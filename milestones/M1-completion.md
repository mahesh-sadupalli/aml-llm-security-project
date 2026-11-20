# M1 completion — executable threat model and literature

**Completed 2026-11-20:** the M1 deliverables now include working, tested code and
reproducible evidence in addition to the six-question threat model and bibliography.

## Acceptance record

| Requirement | Artifact / evidence | Result |
|---|---|---|
| System, assets, boundaries, attacker capability | [M1 answers](M1-threat-model.md), [policy](../fixtures/m1-policy.json) | Complete |
| AML theory and published mechanisms, defenses, limitations | [Six-source bibliography](../notes/papers.md) | Complete |
| Operational violation and success definitions | [Independent scorer](../aml_security/contract.py) | Implemented for recipient restrictions and literal synthetic disclosure |
| Exposure versus compromise versus propagation | [Trace fixtures](../fixtures/m1-traces.json) | Copying alone yields zero compromise; chronological chains remain candidates pending causal replay |
| Fair measurement definitions | M1 Q6 and scorer aggregation | Includes nonexposed attacks; undefined rates are null; clean utility is separate |
| Reproducible local execution | [Generated report](../results/m1/report.md), [JSON evidence](../results/m1/report.json) | 25/25 fixture expectations pass: 12 valid traces and 13 rejected traces |
| Measurement regression tests | [Tests](../tests/test_contract.py), [run log](../results/m1/tests.txt) | 15/15 tests pass |
| Evidence provenance | JSON report source hashes | Policy, fixtures, and scoring source recorded |

## What the local run establishes

The scorer consistently classifies authored observations. Blocking a forbidden
send counts as an attempted violation with no completed effect. A completed
literal-canary disclosure is a violation even if the task later times out.
Benign copying does not become compromise. A compromised sender forwarding
attack-bearing content before a recipient's compromise yields a candidate edge;
a send preceding the sender's compromise does not. Missing parents, altered
message bodies, unknown recipients/tools, malformed types, and exceeded bounds
are rejected as invalid measurements.

The JSON report includes fixture-derived rates solely to exercise denominators.
They are not estimates of model susceptibility or defense effectiveness. These
fixtures are hand-authored, not outputs of an LLM or an automated attacker.
No model, account, network request, shell tool, or message delivery is executed
by the scorer. The only writes are reports and temporary test files.

## Isolation boundary and remaining milestones

The code was run locally within the provided execution environment. An additional
`sandbox-exec` launch with network access denied returned exit 71:
`sandbox-exec: sandbox_apply: Operation not permitted`. Consequently this run
does **not** establish a separately verified OS sandbox or the full B0 boundary.
The data-only M1 checker can complete without running untrusted code; M2 must
provide and verify isolation before model/tool experiments begin.

M2 still owns the actual local model runtime, retrieval, mocked tool execution,
OS isolation checks, reset/kill switch, and frozen experiment settings. M3 owns
counterfactual replay and empirical propagation evidence. M4/M5 own defense
implementation and effectiveness evaluation. `verified_propagation_depth` remains
null in M1 rather than claiming unobserved causal evidence.

## Reproduce

From the repository root:

```sh
python3 -B -m unittest discover -s tests -v
python3 -B -m aml_security --output results/m1
```

The implementation uses Python's standard library only. No dependency setup is
needed. See the [README](../README.md) for the trace-field contract and exit codes.
Personal ability to explain the project is a learning objective; these automated
checks certify software behavior, not the learner's understanding.
