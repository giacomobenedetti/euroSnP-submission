# MulVAL verification

Verified on 2026-10-19 with the locally pinned image:

```text
sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d
```

## Reachable goal

MulVAL generated a 31-node attack graph for:

```prolog
attackGoal(a2_reachable_exists('A2_ARTIFACT_POISONING')).
```

The terminal derivation was:

```text
R_A2_REACHABLE_EXISTS
└── R_A2_GOAL_UNVALIDATED
    ├── validation_status(..., absent)
    ├── R_CAPABILITY_PULL_REQUESTS_WRITE
    │   └── effective_permission(consumer_job, pull-requests, write, established)
    ├── R_A2_EXECUTION
    │   ├── artifact_sensitive_use(..., code_execution, package_lifecycle:pnpm_install)
    │   └── R_A2_CROSS_RUN_BINDING
    │       ├── cross_run_artifact_binding(...)
    │       ├── consumes_artifact(...)
    │       ├── R_A2_WORKFLOW_RUN_EDGE
    │       ├── R_A2_ARTIFACT_PROVENANCE
    │       └── R_A2_ORIGIN
    └── artifact_crosses_trust_boundary(...)
```

The generated graph is evidence-preserving: compact MulVAL symbols are decoded
through `manifest.json`, which also maps each primitive leaf to its FRITKOT fact
ID and evidence.

## Blocked goal

Running the same baseline facts with:

```prolog
attackGoal(a2_blocked_exists('A2_ARTIFACT_POISONING')).
```

returned:

```text
No attack paths found.
```

This is expected for the historical vulnerable baseline: it contains an absent
validation status and no `effective_validation` control. A separate fixed or
counterfactual model must add positive control evidence before the blocked goal
can be derived.

## Important scope note

This verifies the pinned-workflow-evidence-to-MulVAL boundary and the A2 rules
against a known attack. The structural facts are anchored to exact source
lines. The remaining semantic annotations are described in the example README;
automating those contracts is the next extractor milestone.
