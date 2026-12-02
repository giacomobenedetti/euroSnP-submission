# MulVAL verification

Verified on 2026-10-19 with the locally pinned image:

```text
sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d
```

The two vendored workflow files matched the SHA-256 values in
`workflow-lock.json`. The Go conformance oracle returned
`reachable_present` before the MulVAL run.

## Reachable goal

MulVAL generated a 35-node attack graph for:

```prolog
attackGoal(a2_reachable_exists('A2_ARTIFACT_POISONING')).
```

There are two terminal capability branches because the consumer has both
`pull-requests: write` and `issues: write`. Their shared derivation is:

```text
R_A2_REACHABLE_EXISTS
└── R_A2_GOAL_UNVALIDATED
    ├── validation_status(..., absent)
    ├── R_CAPABILITY_PULL_REQUESTS_WRITE or R_CAPABILITY_ISSUES_WRITE
    ├── R_A2_EXECUTION
    │   ├── artifact_sensitive_use(..., code_execution,
    │   │                          local_module_load:javascript_require)
    │   └── R_A2_CROSS_RUN_BINDING
    │       ├── cross_run_artifact_binding(...)
    │       ├── consumes_artifact(...)
    │       ├── R_A2_WORKFLOW_RUN_EDGE
    │       ├── R_A2_ARTIFACT_PROVENANCE
    │       └── R_A2_ORIGIN_REVIEW
    └── artifact_crosses_trust_boundary(...)
```

The generated PDF is
[`../../output/pdf/spiffe-spire-ghsl-2026-204-attack-graph.pdf`](../../output/pdf/spiffe-spire-ghsl-2026-204-attack-graph.pdf).

## Blocked goal

Running the same facts with:

```prolog
attackGoal(a2_blocked_exists('A2_ARTIFACT_POISONING')).
```

returned:

```text
No attack paths found.
```

That is expected for the vulnerable baseline: validation of the JSON fields
happens only after the attacker-replaceable local module has already been
loaded, so there is no positive `effective_validation` fact at the execution
transition.
