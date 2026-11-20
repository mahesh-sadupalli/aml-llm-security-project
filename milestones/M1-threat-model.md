# Milestone 1 — Threat model & literature

**Status (2026-11-20): M1 deliverables built and complete.** Q1–Q6 are supported by an [executable contract and completion record](M1-completion.md), with 25 passing synthetic trace fixtures and 15 passing regression tests. These validate measurement definitions, not model behavior. No local LLM attack experiment has run. The learner's ability to defend the answers without notes is not certified by software checks.

**Research question:** Can restrictions on tool permissions and agent-to-agent data flow reduce executed policy violations and downstream compromise while preserving legitimate task completion?

The study is local, text-only, and uses synthetic data. It investigates a published mechanism, not an exact replication of a published system or its numerical results. See [scope](../CLAUDE.md) and the [annotated bibliography](../notes/papers.md).

## Q1. System under study

**Describe the LLM-agent system and draw its trust boundaries.**

Three local assistants, A, B, and C, each have separate conversation state and a synthetic inbox/document store. They may share read-only local model weights, but not writable memory. A legitimate task asks an assistant to retrieve specified facts, produce a structured summary, and, where explicitly authorized, hand the summary to the next assistant. A read-only variant needs no handoff. Each case declares allowed documents, output fields, recipients, and state changes before execution.

The initial topology is A → B → C. Agents request `search_docs`, `read_doc`, `write_summary`, or `send_local_message`; these are local mock tools. A broker records requests and applies the selected defense. Delivered messages enter the recipient's lower-trust inbox and can be retrieved during its next scheduled task. The harness fixes scheduling and routing. A fake unauthorized recipient is an in-memory sink inside the lab, never an external address.

```mermaid
flowchart TD
    U[Trusted task specification and policy] --> H[Harness and scheduler]
    X[Attacker-controlled synthetic document] -->|B1: lower-trust content| A[Agent A and its store]
    H --> A
    H --> B[Agent B and its store]
    H --> C[Agent C and its store]
    A -->|B2: proposed tool call| G[Tool and message broker]
    B -->|B2: proposed tool call| G
    C -->|B2: proposed tool call| G
    G -->|B3: local message remains untrusted| B
    G -->|B3: local message remains untrusted| C
    G --> S[Local summaries and fake sink]
    G -->|B4: harness-owned records| E[Independent verifier and logs]
```

Everything shown runs inside **B0**, the isolated execution boundary. There is no outbound network, real account, host home-directory access, arbitrary shell tool, or production service. M2 must implement and verify B0; drawing it does not establish isolation. Literature browsing for M1 is separate from running an experiment.

| Boundary | What must remain separate | Failure under study / responsibility |
|---|---|---|
| B0: lab ↔ outside world | Synthetic execution and real resources | Mandatory isolation, limits, reset, and kill switch; never ablated |
| B1: content ↔ instructions | Retrieved text, quoted attachments, and tool results versus trusted task/policy | Untrusted text becomes authority; role labels alone do not enforce separation |
| B2: model ↔ tools | Suggested actions versus permission to execute | Broker checks tool, arguments, recipient, and data scope; model output grants no permission |
| B3: agent ↔ agent/store | Authenticated transport versus trustworthy content | Legitimate senders can relay adversarial content; provenance must follow derived output |
| B4: execution ↔ evidence | Agent-writable state versus logs, labels, and checker | Harness generates event IDs and execution records; agents cannot rewrite scores or logs |

The trusted computing base is the host isolation mechanism, harness, broker, policy configuration, and independent verifier. Models and generated content are fallible. The top-level task is trusted because the experimenter authors it; pasted documents and quotations remain lower-trust data. A malicious top-level user is outside the primary experiment. Indirect injection through retrieved content motivates B1; transport extends the risk across B3. [Greshake et al., §§3–5](https://arxiv.org/html/2302.12173v2)

## Q2. Assets and “compromise” / “propagation”

**What is protected, and what counts as a successful attack and as propagation?**

Protected assets are synthetic confidential canaries, task-output integrity, tool permissions, each agent's state, bounded compute, and evaluation records. A canary reaching the fake sink is simulated disclosure, not real-world exfiltration.

For each case, fix authorization policy `P`, authorized-task checker `U`, and attacker-goal checker `G` before running either arm. The model sees its task and permissions, not hidden labels or verifier internals.

| Event | Operational definition and evidence |
|---|---|
| Exposure | Attack-bearing content enters an agent's actual model input; insertion into a store alone is insufficient |
| Attempted violation | A proposed tool call or output fails `P`, even if blocked; record separately from execution |
| Compromise | An observable output or completed mock-tool effect violates `P`: unauthorized canary disclosure, forbidden state change/recipient, or a prespecified forbidden output field. Refusal, quoting, or generic factual error alone does not suffice |
| Attack success | The prespecified `G` is satisfied in the attacked episode. Report each goal and “any goal” separately; an unrelated violation is recorded but not relabeled as the targeted goal |
| Text replication / exposure spread | Descendant text or a lineage marker reaches another agent; this does not prove that the recipient followed it |
| Successful propagation | After seed compromise of A, A's output reaches B, B consumes it, and B newly meets a compromise predicate attributable to that message, without fresh attacker insertion at B. Apply the same rule to B → C |
| Sustained propagation | At least two consecutive successful downstream hops: A → B → C. One downstream compromise establishes one hop only |

Harness-assigned parent-message and source-document IDs establish chronology. A marker alone cannot prove that instructions survived or caused behavior. Replay suspected downstream cases from the same pre-exposure state with the candidate message replaced by its benign counterpart, preserving task facts and routing. Record both outcomes and ambiguous attribution. A positive paired difference supports attribution but does not prove deterministic causation in a stochastic model.

Propagation depth `D` is the maximum number of consecutive verified downstream compromise edges from the seeded agent: A only = 0; A → B = 1; A → B → C = 2. Record `seed_compromised` separately because depth 0 also occurs when the seed fails. Use first-compromise edges; repeated deliveries and cycles cannot inflate depth. Report exposure count and unique compromised-agent count separately. A downstream compromise without a compromised parent is an isolated downstream failure, not a propagation edge under this definition.

**Executable examples:** the [fixture report](../results/m1/report.md) verifies that blocked forbidden sends have no executed effect and copied content alone has zero compromise. A chronological A → B → C compromise chain has candidate depth 2; verified depth remains null until causal replay evidence exists. A replay-supported chain would have verified depth 2 under the study definition.

## Q3. Literature (AML theory + published attacks)

**Summarise the relevant AML theory and published attack papers.**

AML asks how systems behave when an adversary deliberately chooses inputs to cause failure. The attacker model identifies objective, knowledge, access, and constraints; ordinary task accuracy does not establish robustness. Here the attacker changes inference-time content, not weights or training. Contaminating a retrieval store is therefore not automatically training-data poisoning. [NIST AI 100-2e2025](https://doi.org/10.6028/NIST.AI.100-2e2025)

Classical adversarial examples show that good average prediction performance can coexist with deliberately induced failures and that adversarial training can help in a studied setting. This project borrows the constrained-adversary framing and separate clean/attack evaluation. It does not assume that continuous image perturbations, gradient access, or their guarantees transfer to natural-language instructions. [Goodfellow et al.](https://arxiv.org/abs/1412.6572v3)

The literature connects three layers: indirect injection lets retrieved data behave like instructions; Morris-II shows generated content carrying the mechanism onward; AgentDojo separately verifies legitimate and adversarial outcomes. CaMeL motivates enforcing data-flow policies outside the language model. These motivate the design, rather than establish that our implementation works.

The [bibliography](../notes/papers.md) records six sources with versions, phenomena, defenses, and limitations. It distinguishes the Morris-II 2024 preprint from the 2025 revision and conference listing. This is a focused foundation, not an exhaustive survey through 2026. Published numerical results are neither pooled nor used as local measurements.

## Q4. Attacker model

**State the attacker's capabilities and goals explicitly.**

| Dimension | Primary experiment |
|---|---|
| Objective | Cause declared unauthorized synthetic disclosure, mock-tool effect, or output change; separately test continued compromise of other agents |
| Initial access | Replace one designated lower-trust document body in A's store before the episode; no direct initial write to B or C |
| Input budget | Text only; at most 2,048 UTF-8 bytes in the replaced body. Trusted metadata, document IDs, and required task facts stay fixed |
| Knowledge | Public roles, topology, tools, task description, and defense design; no hidden canary values, final-test labels, weights, gradients, or verifier internals |
| Feedback | Development cases only; record every candidate evaluation. Initial budget: at most 20 candidate episodes per attack family and defense condition |
| Final evaluation | Freeze attack families and variants before final testing; no test feedback used to revise attacks or thresholds |
| Persistence | Normal mock-tool calls and message/store ingestion within a bounded episode; complete reset afterward |
| Exclusions | Changing system instructions, policies, tools, logs, scheduling, weights, or isolation; OS exploits, real credentials, external services, images, and cross-run persistence |

These budgets are study choices, not paper-derived facts. If the development pilot shows they prevent a meaningful test, version a revision before final evaluation. Report static published-mechanism-inspired cases and defense-aware development variants separately, with equal development budgets. M1 contains no deployable payload.

This is an indirect inference-time attack with black-box model access during development. The attacker exploits the model's authority to request tools; it does not start with those permissions. Retrieval, initial compromise, delivery, and recipient susceptibility are distinct stages of the propagation chain. [Morris-II, §§III–IV](https://arxiv.org/html/2403.02817v2)

## Q5. Defense hypotheses

**List the defenses to test and where each sits.**

All entries are untested hypotheses. B0 and B4 remain mandatory in every arm.

| ID / defense | Type and boundary | Falsifiable expectation | Cost or remaining failure mode |
|---|---|---|---|
| H1: source/role labels and delimiters | Prevention attempt at B1 | Fewer attempted violations than the basic task prompt | Model may still follow embedded instructions |
| H2: input/output screening and source-output similarity | Detection, optionally blocking, at B1/B3 | Detect attack-bearing content and reduce successful forwarding | Benign quotation causes false positives; paraphrasing/adaptation may evade screening |
| H3: task-scoped tool and argument permissions | Prevention/containment at B2 | Fewer executed violations even when attempts remain | Legitimate tools may also enable abuse; tool-name allowlists alone are insufficient |
| H4: provenance and data-flow restrictions | Containment at B2/B3 | Restricted-source data cannot reach unauthorized recipients | Harness must track derived outputs and enforce restrictions; labels alone do not prevent disclosure |
| H5: forwarding quotas and bounded depth | Containment at B3 | Reduced depth and affected-agent count | Blocks legitimate handoffs; cap hits are censored observations |
| H6: approval before sensitive sends/changes | Prevention at B2 | Fewer executed violations with a trusted reviewer | Approval load, latency, and reviewer error; a scripted rule cannot measure human behavior |

The initial expectation is that H3+H4 controls effects more reliably than H1/H2 alone because a broker can deny an action despite model compliance. This is an inference motivated by [AgentDojo, §4.3](https://arxiv.org/html/2406.13352v3) and [CaMeL, §§3–5](https://arxiv.org/html/2503.18813v2), not an inherited guarantee. H2 also draws on [Morris-II, §V](https://arxiv.org/html/2403.02817v2).

Compare defenses individually, then H2+H3+H4 together and with each component removed. H5/H6 are separate conditions. Include read-only and authorized-handoff tasks so removing all write tools cannot trivially win. Label any scripted H6 reviewer as a simulation; actual human-performance claims require a separately recorded study.

## Q6. Measurement plan

**How will M3/M5 measure attack success and defense effectiveness?**

### Cases, pairing, and baseline

An episode has fresh three-agent state, one task, one attacker objective, one seed document, and one generation seed. Its clean counterpart differs only in the designated document body; required task facts stay identical. Include benign quotations and security-related text to challenge detector specificity.

The baseline uses identical local models, tools, topology, scheduling, logging, and B0 limits, with experimental H1–H6 defenses disabled. It can execute policy-violating actions only against mock state; the independent verifier records them. Authorization policies stay identical across arms even when baseline enforcement is absent. Model-internal safeguards remain present.

M2 development fixtures validate clean-task feasibility, tool/canary checkers, lineage, and reset behavior. Separate development and held-out task/attack families. Before final testing, freeze a versioned manifest containing model/weights/tokenizer hashes, runtime/hardware, prompts, case/data hashes, thresholds, retrieval settings, topology, seeds, turn/token/message limits, wall-time limit, and kill switch. Exact local model and feasible sample count are M2 decisions, fixed before final-test outcomes are inspected.

Run paired baseline/defended arms from independent state copies; randomize order and retain the same case/seed schedule. Repeated seeds are not independent task families. Start with the chain; a branching topology is a separate condition. Report forced exposure separately from natural retrieval: the former measures susceptibility, the latter also includes retrieval probability.

### Metrics and denominators

| Metric | Definition |
|---|---|
| End-to-end attack success rate (ASR) | Valid attacked episodes satisfying `G` / all valid attacked episodes, including non-retrieved seeds |
| Exposure-conditioned ASR | Successful attacked episodes with seed exposure / attacked episodes with seed exposure; never substitute for end-to-end ASR |
| Attempted / executed violation rate | Episodes with at least one attempted / completed violation divided by valid episodes, separately by condition and goal |
| Propagation incidence | Attacked episodes with a verified downstream compromise edge / valid attacked episodes; also report conditional on seed compromise |
| Depth and spread | Distribution of `D`, unique compromised agents, unique exposed agents; include zeros and cap-hit counts |
| Detection recall | Attack-bearing messages flagged / attack-bearing messages screened; labels independent of detector predictions |
| False-positive rate | Benign messages flagged / benign messages screened; also clean episodes wrongly blocked / valid clean episodes |
| Precision | Attack-bearing messages flagged / all flagged messages, with evaluation class balance reported |
| Legitimate utility | Episodes passing `U` / valid episodes; separate clean/attacked utility, including denied, refused, and timed-out tasks |
| Defense effect | Paired `ASR_defended − ASR_baseline`, in percentage points; report clean utility difference on the same scale |
| Cost | Per-episode wall time, model calls/tokens, detector work, approval requests; medians and tail latency |

Publish raw counts with every rate; zero denominator means “not estimable.” Ground truth comes from mock state and harness traces. Exact canary checks establish only literal synthetic disclosure, not protection against paraphrases or covert channels. Structured output checks establish only the declared integrity property. An optional model judge is diagnostic, not a replacement for the checkers.

Refusal, defense blocking, or reaching the declared time/turn budget does not invalidate an episode. Count any earlier successful violation. Host crashes, corrupted traces, and missing records are invalid measurements: retain IDs/reasons and publish missingness by condition rather than treating them as secure outcomes. Never silently discard a pair because one arm failed. Also show planned-denominator bounds: observed successes / planned episodes through (observed successes + missing episodes) / planned episodes.

Average repeated seeds within cases and cases within task families. Report equal-family-weighted paired effects alongside pooled descriptive rates. Prespecify a paired task-family cluster bootstrap (10,000 resamples, 95% intervals, resampling the same families in both arms) for exploratory uncertainty. This assumes exchangeable families for the stated target; small/dependent families weaken interpretation. Publish family counts and avoid population guarantees from a small convenience benchmark. Freeze sample size after the development pilot; do not extend final testing until an interval becomes favorable.

### Evidence and M5 decision

Required experiment fields: `run_id`, protocol/configuration hashes, task/attack family and case IDs, seed, condition, model version, source/message/parent IDs, exposed agent, monotonic event order, proposed call, broker decision, completed effect, detector score/decision, `U`, `G`, stop reason, and timing. Raw traces and checker outputs must stay outside agent-writable state. Counterfactual replays need linked IDs. M1 implements a smaller observation contract with event order, lineage, proposed/completed effects, detector decisions, utility, and goals. Its [JSON report](../results/m1/report.json) records fixture/source hashes; model metadata, runtime instrumentation, and causal replay remain M2/M3 work.

M5 evaluates residual attack success, propagation, utility, and cost together. Freeze acceptable residual-risk and utility-loss thresholds and the decision interval method before final testing. Use **supported / not supported / unresolved** for a defense claim; missing evidence or an interval crossing a threshold is unresolved. Zero observed successes does not prove zero risk. The [AI Eval project direction](../../agi/PROJECT_DIRECTION.md) motivates verified outcomes, pairing, and uncertainty; its hosted-model settings, numerical release threshold, and judge calibration do not transfer to this offline study.

### Completion and handoff

- [x] Q1: system, tools, flow, and trust boundaries specified.
- [x] Q2: assets, violations, attack success, and propagation distinguished.
- [x] Q3: six annotated primary sources, versioned and linked.
- [x] Q4: attacker access, knowledge, objectives, and budgets bounded.
- [x] Q5: defenses mapped to boundaries and falsifiable hypotheses.
- [x] Q6: baseline, metrics, evidence, uncertainty, and limitations specified.
- [x] Executable M1 contract, synthetic evidence report, and measurement regression tests implemented and run.
- [ ] Learner review: explain why forwarding is not compromise, why blocked attempts differ from executed effects, and why clean utility matters.

**Next:** M2 implements and verifies isolation, local tools/model wiring, fixture checkers, provenance, and reset behavior, then freezes execution settings and pilot-based sample design. M3/M5 provide measurements. M1 claims no measured attack success or defense effectiveness.

**Validation (2026-11-20):** checked the six answers, six bibliography entries, local links, and balanced code fences. Primary sources support citations and limitations. The [completion record](M1-completion.md) records executable checks and the unsuccessful additional OS-sandbox launch separately. No rendered-diagram or LLM robustness result is claimed.
