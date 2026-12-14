# 06. Receipt Integrity vs Proof of Policy Safety

License: Apache-2.0

A Knolo query receipt (`openclaw-knolo-query-v1`) exported via
`knolo receipt export`, verified via `knolo receipt verify`, and cited via
`knolo receipt cite` proves **retrieval integrity**:

- The queried image bytes matched `pack.byteSha256`.
- The mounted V5 state root matched `pack.stateRoot`.
- The query plan, authorization decision, and returned spans replay
  deterministically against that pinned image.

A receipt is an integrity check. It does not mean a claim is proven.

## Valid-receipt abstention rule for security agents

Suppose an agent searches a pinned policy pack with `limit: 1` for
`"R-200 DENY 5432"` and receives a valid, verifiable receipt citing rule
`R-200`. That receipt proves rule `R-200` is present in the pinned image, **not**
that port `5432` is blocked.

If the agent has not retrieved and verified the complete precedence prefix (all
rules with `priority < citedRule.priority` plus the terminal default rule), an
independent policy gate must return **`ABSTAIN`**
(`INCOMPLETE_PRECEDENCE_WINDOW`) rather than certifying `BLOCKED`.
