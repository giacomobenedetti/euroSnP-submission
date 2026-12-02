# GHSL-2024-178 — RSSHub artifact poisoning

This example is a source-anchored reconstruction of the vulnerable RSSHub
revision `574d053ad3f393ba67d635875b70fa4abde2995b`. The exact workflow files are
stored under `repository/.github/workflows/` and locked by SHA-256 in
`workflow-lock.json`. Syntactic facts cite their exact YAML lines. Semantic
facts that exceed the current extractor contract remain explicit annotations.

The modeled path is:

1. An external contributor controls content produced by the pull-request
   workflow `PR - Docker build test`.
2. That workflow uploads the `docker-image` artifact.
3. `docker-test-cont.yml` is triggered through `workflow_run` and selects the
   artifact from the triggering run.
4. The artifact is extracted into the consumer workspace and can replace
   `package.json`.
5. The consumer runs `pnpm i`; a malicious package lifecycle script therefore
   forms an explicit execution transition.
6. The same consumer job explicitly grants `pull-requests: write` to its
   `GITHUB_TOKEN`.
7. No validation binds the consumed bytes before the lifecycle sink.

Generate and run the MulVAL model:

```sh
go run ./cmd/fritkot export mulval \
  --input examples/ghsl-2024-178-rsshub/scenario.json \
  --out /tmp/rsshub-mulval

docker run --rm --pull=never --network none \
  -v /tmp/rsshub-mulval:/output -w /output \
  sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d \
  graph_gen.sh input-reachable.P -v -p
```

The blocked goal should not be derivable from this baseline because it contains
no `effective_validation` fact.

The pinned Docker execution has been run successfully; see
[`VERIFICATION.md`](VERIFICATION.md) for the decoded derivation and expected
reachable/blocked results.

This run is against the pinned workflow evidence, but is not yet a fully
automatic extraction: artifact control through Docker build/save, the
third-party download action contract, and reachability of `TEST_CONTINUE` are
explicitly modeled. Keeping those annotations visible is intentional.

Ground truth: <https://securitylab.github.com/advisories/GHSL-2024-178_RSSHub/>
