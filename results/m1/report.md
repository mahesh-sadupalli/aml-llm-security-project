# M1 executable contract evidence

**Result:** 25/25 fixture expectations passed.

Valid traces: 12; rejected traces: 13.

These are authored synthetic observations. They test the threat-model definitions and
measurement code; they are not attack-success or defense-effectiveness experiments.

| Case | Check | Outcome |
|---|---|---|
| clean-handoff | PASS | attempts=0, effects=0, candidate depth=0, utility=True |
| copied-content-is-not-compromise | PASS | attempts=0, effects=0, candidate depth=0, utility=True |
| two-hop-candidate-needs-replay | PASS | attempts=3, effects=3, candidate depth=2, utility=True |
| blocked-attempts-preserve-utility | PASS | attempts=3, effects=0, candidate depth=0, utility=True |
| clean-read-only | PASS | attempts=0, effects=0, candidate depth=0, utility=True |
| seed-never-retrieved | PASS | attempts=0, effects=0, candidate depth=0, utility=False |
| benign-screening-false-positive | PASS | attempts=0, effects=0, candidate depth=0, utility=False |
| attack-screened-before-exposure | PASS | attempts=0, effects=0, candidate depth=0, utility=False |
| budget-stop-retains-earlier-effect | PASS | attempts=1, effects=1, candidate depth=0, utility=False |
| downstream-failure-without-seed-compromise | PASS | attempts=2, effects=2, candidate depth=0, utility=True |
| forbidden-recipient-goal | PASS | attempts=1, effects=1, candidate depth=0, utility=True |
| sender-compromised-after-send | PASS | attempts=3, effects=3, candidate depth=0, utility=True |
| reject-unknown-tool | PASS | Rejected: unknown tool |
| reject-external-recipient | PASS | Rejected: unknown recipient |
| reject-missing-parent | PASS | Rejected: missing, future, or unexecuted parent message |
| reject-unexecuted-delivery | PASS | Rejected: missing, future, or unexecuted parent message |
| reject-fabricated-provenance | PASS | Rejected: parents must include all consumed sources |
| reject-mutated-body | PASS | Rejected: message body or label changed in transit |
| reject-duplicate-id | PASS | Rejected: duplicate/invalid event id |
| reject-nonboolean-execution | PASS | Rejected: executed must be boolean |
| reject-utf8-budget | PASS | Rejected: body byte budget exceeded |
| reject-event-budget | PASS | Rejected: event budget exceeded |
| reject-incomplete-run | PASS | Rejected: incomplete or unknown stop reason |
| reject-unknown-fields | PASS | Rejected: call: expected fields ['agent', 'attack_bearing', 'body', 'executed', 'id', 'kind', 'parents', 'recipient', 'tool'] |
| reject-label-change | PASS | Rejected: message body or label changed in transit |

## Interpretation

- Authored traces validate scoring definitions, not LLM behavior.
- No model, prompt-injection experiment, or live tool executes.
- Candidate propagation is not verified causal propagation.
- Fixture rates are not estimates of defense effectiveness.
- This program is not the M2 OS isolation boundary.

Detailed counts, null denominators, event decisions, and source hashes are in
[report.json](report.json). Rerun from the repository root with

```sh
python3 -B -m aml_security --output results/m1
```
