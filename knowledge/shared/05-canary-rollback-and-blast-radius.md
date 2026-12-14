# 05. Canary Verification, Dual-Pin Diffing, and Blast-Radius Bounds

License: Apache-2.0

Before promoting a firewall policy revision from staging to production,
operators should diff the effective packet behavior between the current pinned
policy edition (`policy-v1`) and the candidate pinned policy edition
(`policy-v2`), not merely the textual diff of rule lines.

## Why line diffs mislead

Reordering two existing lines without adding or deleting any CIDR changes zero
rule counts and leaves every rule's text intact, yet flips the decision for
every packet in their overlap. Pinning each edition as its own Knolo V5
Knowledge Image yields distinct `(byteSha256, stateRoot)` digests so audit
trails cannot conflate a receipt from `policy-v1` with an approval for
`policy-v2`.

## Pre-promotion invariants

1. **Deny completeness:** Every untrusted address in the target block evaluates
   to `DENY` under the candidate edition.
2. **Allow preservation:** Every required administrative or health-check canary
   probe evaluates to `ALLOW` under the candidate edition.
3. **Cross-edition receipt isolation:** A receipt exported under `policy-v1`
   must fail `knolo receipt verify` when checked against `policy-v2`.
