# Swamp Fence comparison benchmark

The benchmark answers one operational question. Does the framework produce more reproducible, localized, submission-ready findings per token than the same model given the plugin and a direct bug-hunting goal?

## Required corpus

Use a frozen manifest with vulnerable and patched plugin pairs. Positive entries contain hidden ground truth. Patched entries contain no ground truth. The blind target passed to every agent contains only the case ID, plugin slug, version, and source path.

Each positive case should identify the vulnerable file, symbol, route or hook, invariant class, and a paired patched version. Include multiple vulnerability classes and plugin architectures. Keep the held-out split frozen and do not tune prompts against it.

## Compared variants

`raw_agent_direct` gives the analyst one direct source-audit session. It must return one candidate and a VerificationSpec. The deterministic Oracle executes that spec.

`slicer_single_agent_oracle` uses the existing static surface reduction, per-slice structured analyst, and Oracle.

`slicer_multi_agent_skeptic_oracle` adds the independent skeptic before Oracle execution.

All variants use the same source, model selector, per-case timeout, benign-marker policy, and Oracle. Ground truth remains in the evaluator only.

## Command

```powershell
python -m sf.cli eval run .\corpus\my_frozen_corpus.json `
  --split held_out_test `
  --repeats 3 `
  --variants raw_agent_direct slicer_single_agent_oracle slicer_multi_agent_skeptic_oracle `
  --agent-timeout 180 `
  --out .\reports\comparison
```

## Decision rule

The framework earns its additional complexity only when it improves held-out recall and patch-pair pass rate while keeping false positives controlled. Token cost must be reported as tokens per true positive. A run with invalid JSON, no lab probe, or an incomplete status remains a failed execution in the denominator.

The report includes valid JSON rate, lab probe rate, incomplete rate, skeptic true rejections, skeptic false rejections, Oracle-confirmed findings, and dossier readiness. A raw model claim without a passing Oracle replay never counts as a true positive.
