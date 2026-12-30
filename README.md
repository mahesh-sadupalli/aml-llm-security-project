# LLM agent security lab

Can an agent pass useful information to another agent without passing along
instructions that lead to unauthorized actions? This adversarial machine
learning project studies that question with synthetic documents, local
messages and independently scored traces.

## Scope

The lab uses no external services, production tools or real accounts.
[M1](milestones/M1-completion.md) defines the threat model and checks the
scorer against 25 synthetic traces. [M2](milestones/M2-isolation.md) runs
two scripted tasks in isolated macOS workers. No language model has run yet.
The [roadmap](MILESTONES.md) covers the planned experiments and evaluation.

## Quick start

Run the portable checks from the repository root with Python 3.10 or newer
on macOS or Linux. They use only the standard library.

```sh
python3 -B -m unittest discover -s tests -v
python3 -B -m aml_security --output results/m1
```

The first command runs all 24 regression tests. The second checks 25 authored
traces and replaces [report.md](results/m1/report.md) and
[report.json](results/m1/report.json) in the selected directory. It exits
with 0 on success, 1 for failed expectations, and 2 for invalid input or file
errors. The JSON report includes source hashes and individual event decisions.

## Run the M2 isolation check

From a normal macOS terminal with Python 3.10 or newer, run

```sh
python3 -B -m aml_security.lab --output results/m2/smoke.json
```

Each worker must apply its own deny-by-default policy and pass six permission
checks before receiving a task. The supervisor tests the kill switch, checks
the clean traces with the M1 scorer, and repeats a handoff in a fresh process.
Ctrl-C stops the active worker. No downloads, model server or accounts are needed.

Exit 0 means the scripted checks passed. Exit 2 means the run was blocked or
failed. A failed verification leaves earlier evidence in place. Nested sandboxes
can prevent startup. There is no fallback to unrestricted execution.
See the [M2 safety checklist](milestones/M2-isolation.md) and
[recorded run](results/m2/smoke.json) for the scope of this check.

## What M1 covers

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

The M1 implementation covers summary writes, local-message sends, exact canary
disclosure, and recipient restrictions. It does not implement retrieval, model
inference, semantic disclosure detection, H1–H6 defenses, or the M2 OS sandbox.
All effects exist only as JSON data; no live tool executes. The command reads
local fixtures/source files and writes reports. A separate OS isolation boundary
is still needed before executing untrusted model/tool code in M2.

## License

[MIT License](LICENSE) © 2026 Mahesh Sadupalli.
