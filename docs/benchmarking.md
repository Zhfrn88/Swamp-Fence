# Swamp Fence comparison benchmark

The benchmark answers one operational question. Does the framework produce more reproducible, localized, submission-ready findings per token than the same model given the plugin and a direct bug-hunting goal?

## Required corpus

Use a frozen manifest with vulnerable and patched plugin pairs. Positive entries contain hidden ground truth. Patched entries contain no ground truth. The blind target passed to every agent contains only the case ID, plugin slug, version, and source path.

Each positive case should identify the vulnerable file, symbol, route or hook, invariant class, and a paired patched version. Include multiple vulnerability classes and plugin architectures. Keep the held-out split frozen and do not tune prompts against it.

## Compared variants

`raw_agent_direct` gives the analyst one direct source-audit session. It must return one candidate and a VerificationSpec. The deterministic Oracle executes that spec.

`slicer_single_agent_oracle` uses the existing static surface reduction, per-slice structured analyst, and Oracle.

`slicer_multi_agent_skeptic_oracle` adds the independent skeptic before Oracle execution.

`deep_agentic_skeptic_oracle` runs the actual multi-round deep engine. It does not use precomputed slices, so novelty missions, workflow scheduling, adaptive feedback, and coverage gates are part of the measured variant. This variant is opt-in because it requires the Docker lab and a longer per-case deadline.

All variants use the same source, model selector, per-case timeout, benign-marker policy, and Oracle. Ground truth remains in the evaluator only.

## Command

```powershell
python -m sf.cli eval run .\corpus\my_frozen_corpus.json `
  --split held_out_test `
  --repeats 3 `
  --variants raw_agent_direct slicer_single_agent_oracle slicer_multi_agent_skeptic_oracle deep_agentic_skeptic_oracle `
  --agent-timeout 180 `
  --out .\reports\comparison
```

## Decision rule

The framework earns its additional complexity only when it improves held-out recall and patch-pair pass rate while keeping false positives controlled. Token cost must be reported as tokens per true positive. A run with invalid JSON, no lab probe, or an incomplete status remains a failed execution in the denominator.

The report includes valid JSON rate, lab probe rate, incomplete rate, skeptic true rejections, skeptic false rejections, Oracle-confirmed findings, and dossier readiness. A raw model claim without a passing Oracle replay never counts as a true positive.

## Novelty and attacker-path metrics

The held-out corpus should also contain multi-step cases where the write and impact occur in different callbacks, lifecycle transitions, or asynchronous consumers. Record the following additional measures.

- **Workflow recovery rate** measures whether the variant reconstructs the correct writer → state → reader sequence.
- **Attacker-origin validity** measures whether every confirmed result is reproducible by the unprivileged actor while administrator conditioning remains an explicitly excluded environment precondition.
- **Out-of-order and replay coverage** measures how many explicitly declared workflow variants were exercised with clean reset. Canonical `min_replays` consistency and variant coverage are tracked separately in the evidence bundle.
- **Adaptive pivot rate** measures whether a blocked or no-signal probe leads to a different boundary or precondition instead of an identical retry.
- **Novelty localization** measures whether the confirmed root cause crosses at least two components, hooks, or state transitions when the ground truth requires it.

The framework should only be considered better than a direct agent when these metrics improve on held-out cases while the Oracle-confirmed false-positive rate stays controlled. Passing the unit suite alone does not establish that result.

Workflow cases can mark hidden ground truth with `requires_workflow`, `requires_replay_variants`, and `requires_cross_component_localization`. The evaluator reports recovery, attacker-origin validity, replay coverage, adaptive pivot rate, and novelty localization separately from ordinary recall. A raw agent receives zero framework credit for a workflow metric unless it independently reconstructs the same evidence.

## Attacker-origin audit

Every Oracle verification now writes `attack_origin.json`. The artifact identifies the unprivileged actor, attacker setup steps, probe request, and administrator conditioning steps. Administrator conditioning is recorded as an environment precondition and excluded from the exploit path. A report is not evidence of a low-privilege bug when the security-relevant effect depends on an administrator action after the attacker probe.

Manual credential headers such as `Authorization`, `Cookie`, `X-WP-Nonce`, API keys, and the lab secret are rejected during spec normalization and again by the Oracle constructor. This prevents a proposal from labeling a credential-backed request as unauthenticated or subscriber exploitation.

The investigator receives deterministic feedback classifications for capability blocks, nonce blocks, route mismatches, state changes without a proven invariant, candidate violations, and no-signal probes. Each class carries a pivot instruction so a failed request changes the search boundary instead of becoming an identical retry.
