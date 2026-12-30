# Milestone roadmap — AML security project (+ AI Eval final stage)

The [project scope](README.md#scope) limits experiments to a local lab.
Each milestone builds on the evidence from the previous one.

| # | Milestone | What it solves | Key deliverable |
|---|---|---|---|
| M1 — complete | Threat model & literature | Ground the project in AML theory + published attacks; define boundaries, capabilities, and measurable outcomes. | Threat model + bibliography + executable measurement contract + fixture evidence |
| M2 — in progress | Isolated lab testbed | Verify isolation, local execution, reset, and experiment settings. | [Scripted testbed and safety checklist](milestones/M2-isolation.md) |
| M3 | Controlled reproduction & measurement | In the lab only, reproduce the published phenomenon well enough to **measure** it (attack success rate, propagation depth). Mechanism from the papers; keep experiments reproducible and contained. | Experiment harness + baseline attack-success numbers |
| M4 | Detection & containment defenses | Build defenses: input/output screening, tool-call provenance/anomaly checks, least-privilege tools, human-in-the-loop gates, propagation breakers. | Defense code + ablations |
| M5 | AI Eval (final stage) | Systematic evaluation harness that scores attack vs defense across conditions; connects to the AI eval gate ideas in [agent-eval-gate](https://github.com/mahesh-sadupalli/agent-eval-gate). Report detection rate, false-positive cost, residual risk, limitations. | Eval harness + results report + design doc |

## Definition of done per milestone
Every question answered in my own words, each claim backed by a measurement from my own isolated run, scope/safety respected, defensible without notes.

## Progress — 2026-12-30

**M1 built and complete:** [threat model](milestones/M1-threat-model.md), [literature notes](notes/papers.md), machine-readable policy, executable trace validator/scorer, and [local evidence](milestones/M1-completion.md). All 25 fixture expectations and 15 regression tests pass. Run instructions are in [README.md](README.md).

**Evidence boundary:** M1's local run validates measurement logic against authored synthetic traces; it does not measure LLM attack success or defense effectiveness. The additional OS-sandbox launch was unavailable in this environment, so B0 remains an M2 verification requirement. Personal understanding remains a learning objective, not an automated completion claim.

**M2 in progress.** Four fresh macOS workers passed all six permission checks.
The [smoke run](results/m2/smoke.json) confirmed forced termination, read-only
and handoff utility, and matching handoff traces after reset. Only trusted
scripts ran. The full model boundary remains open.

**Next** within M2 is to select and pin a local instruction model and runtime,
recheck isolation with that runtime, pilot clean tasks, then freeze the
experiment settings and sample design. M3–M5 remain pending.
