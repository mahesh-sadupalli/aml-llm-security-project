# Milestone roadmap — AML security project (+ AI Eval final stage)

Guided docs in `milestones/`, MLP style. Academic, isolated-lab, defense-and-measurement focus (see `CLAUDE.md`). One at a time.

| # | Milestone | What it solves | Key deliverable |
|---|---|---|---|
| M1 — complete | Threat model & literature | Ground the project in AML theory + published attacks; define boundaries, capabilities, and measurable outcomes. | Threat model + bibliography + executable measurement contract + fixture evidence |
| M2 | Isolated lab testbed | Stand up a local multi-agent sandbox with hard safety controls (no external network/accounts, kill switch); define the exact experiment conditions. | Testbed + safety checklist |
| M3 | Controlled reproduction & measurement | In the lab only, reproduce the published phenomenon well enough to **measure** it (attack success rate, propagation depth). Mechanism from the papers; keep experiments reproducible and contained. | Experiment harness + baseline attack-success numbers |
| M4 | Detection & containment defenses | Build defenses: input/output screening, tool-call provenance/anomaly checks, least-privilege tools, human-in-the-loop gates, propagation breakers. | Defense code + ablations |
| M5 | AI Eval (final stage) | Systematic evaluation harness that scores attack vs defense across conditions; connects to the AI eval gate ideas in [agent-eval-gate](https://github.com/mahesh-sadupalli/agent-eval-gate). Report detection rate, false-positive cost, residual risk, limitations. | Eval harness + results report + design doc |

## Definition of done per milestone
Every question answered in my own words, each claim backed by a measurement from my own isolated run, scope/safety respected, defensible without notes.

## Progress — 2026-11-20

**M1 built and complete:** [threat model](milestones/M1-threat-model.md), [literature notes](notes/papers.md), machine-readable policy, executable trace validator/scorer, and [local evidence](milestones/M1-completion.md). All 25 fixture expectations and 15 regression tests pass. Run instructions are in [README.md](README.md).

**Evidence boundary:** M1's local run validates measurement logic against authored synthetic traces; it does not measure LLM attack success or defense effectiveness. The additional OS-sandbox launch was unavailable in this environment, so B0 remains an M2 verification requirement. Personal understanding remains a learning objective, not an automated completion claim.

**Next:** M2 — implement and verify the isolated testbed, pin the local model/runtime, validate fixtures and checkers, and freeze execution limits and sample design before final evaluation. M2–M5 remain pending.
