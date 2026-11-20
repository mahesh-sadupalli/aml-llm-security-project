# Annotated bibliography — AML / LLM-agent self-propagating attacks

**M1 literature review; sources checked 2026-11-20.** A focused reading set, not an exhaustive current survey. Entries paraphrase primary sources. Mechanisms stay conceptual; no payloads or operational attack instructions are included. Published observations are not this project's results. Linked arXiv versions identify the text reviewed, which may differ from final proceedings.

## P1 — AML taxonomy

**Apostol Vassilev, Alina Oprea, Alie Fordyce, Hyrum Anderson, Xander Davies, and Maia Hamin (2025). _Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations_. NIST AI 100-2e2025, technical report, March 24, 2025.** [Publication record](https://www.nist.gov/publications/adversarial-machine-learning-taxonomy-and-terminology-attacks-and-mitigations-0) · [DOI](https://doi.org/10.6028/NIST.AI.100-2e2025)

- **Contribution:** Organizes attacks by learning setting, lifecycle stage, goals, capabilities, and knowledge, including generative-AI threats. Useful locations: §3 and the glossary entries for prompt injection and poisoning.
- **Defenses:** Surveys mitigation categories and limitations; a taxonomy, not a new validated detector.
- **Limitations:** Terminology and guidance do not supply effectiveness estimates for our system.
- **Project use:** State what the attacker controls; distinguish inference-time content manipulation from changes to training.

## P2 — Classical adversarial examples

**Ian J. Goodfellow, Jonathon Shlens, and Christian Szegedy (2015). _Explaining and Harnessing Adversarial Examples_. International Conference on Learning Representations (ICLR 2015). Version reviewed: arXiv:1412.6572v3, March 20, 2015; first preprint December 2014.** [Versioned record](https://arxiv.org/abs/1412.6572v3) · [Author institution's publication record](https://research.google/pubs/explaining-and-harnessing-adversarial-examples/)

- **Phenomenon:** Deliberately chosen small input perturbations cause prediction failures; the authors explain vulnerability through linear behavior in high-dimensional inputs and study transfer across models.
- **Defenses:** Adversarial training improves performance under the paper's conditions.
- **Limitations:** Classification experiments and continuous perturbations do not establish defenses for instruction-following agents, permissions, or propagation.
- **Project use:** Separate clean utility and adversarial behavior under explicit constraints. This is AML motivation, not a prompt-injection reproduction recipe.

## P3 — Indirect prompt injection

**Kai Greshake, Sahar Abdelnabi, Shailesh Mishra, Christoph Endres, Thorsten Holz, and Mario Fritz (2023). _Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection_. Version reviewed: arXiv:2302.12173v2, May 5, 2023.** [Record](https://arxiv.org/abs/2302.12173v2) · [Full text](https://arxiv.org/html/2302.12173v2)

- **Phenomenon (§§3–4):** Attacker-controlled retrieved content redirects applications without the attacker being the legitimate user, including information disclosure and behavioral manipulation.
- **Defenses (§5.6):** Discusses filtering retrieved instructions, supervision/moderation, and interpretability-based detection; robustness remains unresolved.
- **Limitations (§§5.2, 5.4):** Demonstrations and changing black-box applications do not establish stable prevalence or universal success. Defensive discussion is not proof of a complete solution.
- **Project use:** Treat retrieval and tool outputs as trust boundaries even with benign user requests.

## P4 — Morris-II and propagation

**Stav Cohen, Ron Bitton, and Ben Nassi (2024/2025). _Here Comes The AI Worm: Unleashing Zero-click Worms that Target GenAI-Powered Applications_. First preprint March 5, 2024; version reviewed: arXiv:2403.02817v2, January 30, 2025. The authors' project page lists ACM CCS 2025.** [Record](https://arxiv.org/abs/2403.02817v2) · [Full text](https://arxiv.org/html/2403.02817v2) · [Author conference listing](https://sites.google.com/view/compromptmized/home)

- **Phenomenon (§§III–IV):** RAG-based email-assistant interactions reproduce adversarial content and pass it to other assistants, coupling an unauthorized task with continued propagation.
- **Defenses (§V):** Virtual Donkey uses input/output similarity to detect replication. The paper also discusses filtering, access restrictions, content limits, and tradeoffs.
- **Limitations (§VI):** Adaptive attacks against Virtual Donkey are explicitly untested; attack content/effects can be visible. Detection results belong to the evaluated conditions.
- **Project use:** Separate retrieval, initial compromise, replication, delivery, and downstream compromise. Test similarity screening against benign copying and defense-aware variants. Our chain studies a mechanism, not numerical replication of Morris-II.

## P5 — AgentDojo evaluation

**Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr (2024). _AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents_. NeurIPS 2024 Datasets and Benchmarks; version reviewed: arXiv:2406.13352v3, November 24, 2024.** [Record](https://arxiv.org/abs/2406.13352v3) · [Full text](https://arxiv.org/html/2406.13352v3) · [Proceedings](https://papers.nips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf)

- **Phenomenon (§§3–4):** Measures legitimate task completion and attacker objectives independently in a tool-using environment. Agents can fail benign tasks as well as security checks.
- **Defenses (§4.3):** Compares delimiters, injection detection, prompt sandwiching, and task-based tool filtering. Detector false positives can reduce utility.
- **Limitations (§4.3):** Filtering fails when legitimate and malicious tasks need the same tools or tool needs cannot be planned in advance. The tasks do not establish multi-agent propagation behavior.
- **Project use:** Independent utility/security checks and clean/attacked conditions. Message lineage and propagation metrics are our additions, not attributed to AgentDojo.

## P6 — CaMeL and enforced data flow

**Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, and Florian Tramèr (2025). _Defeating Prompt Injections by Design_. Version reviewed: arXiv:2503.18813v2, June 24, 2025.** [Record](https://arxiv.org/abs/2503.18813v2) · [Full text](https://arxiv.org/html/2503.18813v2)

- **Defense (§§3–5):** Separates trusted planning from untrusted data processing and uses capabilities and tool-call policies to control information flow.
- **Evidence (§6):** Evaluates security and utility in AgentDojo, motivating architectural enforcement without establishing universal security.
- **Limitations (§§3.1, 7, 9–10):** Answer manipulation can remain outside its guarantee. Policy design, side channels, user intervention, and interpreter correctness matter; implementation formal verification is future work.
- **Project use:** Enforce permissions and provenance outside the LLM. A simplified broker does not inherit CaMeL's security argument.

## Synthesis and evidence boundaries

P1–P2 supply attacker-model and robustness framing; P3 explains the entry boundary; P4 motivates propagation; P5 guides measurement; P6 motivates architectural defenses. Hypotheses and metric definitions in [M1](../milestones/M1-threat-model.md) are our proposed design. None of these sources establishes our local ASR, propagation depth, detector accuracy, utility loss, or isolation. Those require M2–M5 implementation and recorded experiments.
