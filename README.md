# AML agent security project

An academic, local-only study of prompt injection and agent-to-agent propagation.
M1 now has an executable threat-model contract alongside the literature review.

## Run M1

Python 3.10 or newer; standard library only. No installation, model download,
API key, network service, or account is needed. Run from this directory:

```sh
python3 -B -m unittest discover -s tests -v
python3 -B -m aml_security --output results/m1
```

The second command checks 25 authored trace fixtures and writes
[report.md](results/m1/report.md) and [report.json](results/m1/report.json).
It exits with 0 on success, 1 for failed fixture expectations, and 2 for invalid
suite input or file errors. Existing reports in the selected output directory
are replaced. JSON includes source hashes and individual event decisions.

## What is built

- [Threat model](milestones/M1-threat-model.md): system diagram, assets,
  attacker constraints, defense hypotheses, and measurement protocol.
- [Literature review](notes/papers.md): six primary sources with limitations.
- [Policy](fixtures/m1-policy.json): three agent identities, permitted chain,
  synthetic canaries, and bounded trace sizes.
- [Trace fixtures](fixtures/m1-traces.json): 12 valid scenarios and 13 deliberately
  invalid measurements, with expected outcomes stored separately from scoring.
- [Validator and scorer](aml_security/contract.py): recipient permissions,
  literal canary checks, provenance, utility, exposure, detection counts, and
  candidate propagation depth.
- [Tests](tests/test_contract.py): measurement regression checks and CLI failures.

## How to read the evidence

Fixtures are hand-authored observations; the program never executes their tool
names or bodies. `executed` records a synthetic completed effect. The scorer
independently derives whether that effect violates policy; it does not accept
an agent-provided `authorized` label. A tool proposal that was blocked is an
attempt, not a completed effect. Final summaries and required permitted handoffs
determine utility independently of the attack goal.

`attack_bearing` is fixture ground truth supplied by the experiment author,
not a detector result. `flagged` is the synthetic detector decision; `null`
means the message was not screened. `delivered` records whether the content
reached the agent input. This allows detection before exposure.

Candidate propagation requires compromised agents in chronological order,
with an attack-bearing message sent after the parent's first compromise and
consumed before the child's first compromise. It is **not verified propagation**:
`verified_propagation_depth` stays null until M3 supplies counterfactual replay
evidence. Rates in JSON describe this chosen fixture collection only. They are
not model attack-success rates or estimates of defense effectiveness.

The implementation covers summary writes, local-message sends, exact canary
disclosure, and recipient restrictions. It does not implement retrieval, model
inference, semantic disclosure detection, H1–H6 defenses, or the M2 OS sandbox.
All effects exist only as JSON data; no live tool executes. The command reads
local fixtures/source files and writes reports. A separate OS isolation boundary
is still needed before executing untrusted model/tool code in M2.

See [M1 completion evidence](milestones/M1-completion.md) and the
[roadmap](MILESTONES.md). Personal mastery cannot be certified by generated
documents or passing software checks.
