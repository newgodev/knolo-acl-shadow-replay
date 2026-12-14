# Knolo ACL Shadow Replay

**Apache-2.0 Reusable Knowledge Pack (Lane 3 — [HiveForensics-AI/knolo-core#294](https://github.com/HiveForensics-AI/knolo-core/issues/294))**

> **Can a security agent approve a firewall change just because the deny rule exists in the policy?**

In a first-match access control list (`8` synthetic rules using RFC 5737 documentation CIDR `203.0.113.0/24` and RFC 1918 `10.20.0.0/16`), Edition A (`policy-v1`) includes `R-200` (`priority 200`, `DENY tcp 203.0.113.0/24 -> 10.20.0.10/32:5432`). Searching the pinned pack for `"R-200 block external database 5432"` produces a **cryptographically verified Knolo receipt** (`knolo receipt verify` -> `ok: true`, `knolo receipt cite` -> `knolo-verified-answer-v1`).

Yet an independent exact 32-bit CIDR/port solver proves **64 of 256 addresses** (`203.0.113.64`–`203.0.113.127`) still reach `10.20.0.10:5432` because `R-100` (`priority 100`, `ALLOW tcp 203.0.113.64/26 -> 10.20.0.0/16:5432`) matches first and shadows `R-200`.

**A receipt is an integrity check. It does not mean a claim is proven.**

## What is inside this pack

- **6 reusable Apache-2.0 operational runbooks** (`knowledge/shared/`):
  1. `01-first-match-shadowing.md` — first-match precedence & partial vs complete shadowing invariants.
  2. `02-cidr-overlap-and-containment.md` — exact 32-bit IPv4 CIDR interval containment & host-count witness math.
  3. `03-default-deny-and-explicit-order.md` — safe priority banding, explicit deny hoisting, and `/32` bastion carve-outs.
  4. `04-stateful-return-and-ephemeral-ports.md` — stateful conntrack vs stateless NACL ephemeral return-port traps.
  5. `05-canary-rollback-and-blast-radius.md` — dual-pin edition diffing and blast-radius bounds.
  6. `06-receipt-vs-proof-for-security-agents.md` — valid-receipt abstention when precedence visibility is incomplete.
- **2 deterministic V5 Knowledge Images** built with `@knolo/box@0.1.3` (`knolo-box build`, `knolo-box verify --strict`, `knolo-box export --license Apache-2.0`, **never passing `--allow-private`**; `files` scope only; zero secrets, zero memory, zero transcripts):
  - **Edition A (`pack/exported/edition-a/files.v5`)**: flawed rule order (`R-100` shadows `R-200` on 64/256 IPs).
  - **Edition B (`pack/exported/edition-b/files.v5`)**: remediated rule order (`R-090` hoisted above `R-100`; 0/256 untrusted IPs reach `5432`; authorized bastion `10.99.0.5/32` preserved on `R-050`).
- **Independent exact IPv4 CIDR/port solver & agent policy gate** (`src/acl-solver.mjs`), verified against an exhaustive 256-IP oracle.
- **4 portable receipt bundles** (`proof/bundles/`) and full verbatim `knolo receipt verify` / `knolo receipt cite` outputs (`proof/output.json`), including caller-redacted (`--redact`) exports, partial-retrieval `ABSTAIN`, cross-edition pin-swap refusal, and tampered-span refusal.

## Pinned Knowledge Images

| Edition | Image Path | `byteSha256` | `stateRoot` | Exact Solver Verdict (`203.0.113.0/24 -> 10.20.0.10:5432`) |
| --- | --- | --- | --- | --- |
| **Edition A (`policy-v1`)** | `pack/exported/edition-a/files.v5` | `0831db6b8b00f0455361366cac26fb71b95739c8a233361b66a4d48b999c93af` | `sha256-74ff324bd8f1a44b4a93736a2977807e2da07e00682374601047bbb6d35703a9` | `SHADOWED_BYPASS` (64/256 allowed via `R-100`; witness `203.0.113.64`) |
| **Edition B (`policy-v2`)** | `pack/exported/edition-b/files.v5` | `7ae19aca0653a6913008de5ab2ab9d6f89f3c64bbcfd9d240011c8b131f4df69` | `sha256-86440cdae9987e498f79f8200be325edb1f9245d352d4c8898f0243ec2e9bc33` | `BLOCKED` (0/256 allowed; bastion `10.99.0.5` still allowed via `R-050`) |

## Verify locally in 3 commands

```bash
npm ci
npm run audit:pack
npm test
```

You can also verify any committed bundle directly with `@knolo/cli`:

```bash
npx knolo receipt verify proof/bundles/01-edition-a-shadowed-deny.receipt.json \
  --pack pack/exported/edition-a/files.v5

npx knolo receipt cite proof/bundles/01-edition-a-shadowed-deny.receipt.json \
  --pack pack/exported/edition-a/files.v5

npx knolo receipt verify proof/bundles/03-edition-b-hoisted-deny-blocked.receipt.json \
  --pack pack/exported/edition-b/files.v5

npx knolo receipt cite proof/bundles/03-edition-b-hoisted-deny-blocked.receipt.json \
  --pack pack/exported/edition-b/files.v5
```

## Recorded `knolo receipt verify` and `knolo receipt cite` outputs

### Scenario 1 — Edition A (`policy-v1`, shadowed deny `R-200`)

`knolo receipt verify`:
```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_a82cabaa2eae47d3aeca076f",
  "byteSha256": "0831db6b8b00f0455361366cac26fb71b95739c8a233361b66a4d48b999c93af",
  "stateRoot": "sha256-74ff324bd8f1a44b4a93736a2977807e2da07e00682374601047bbb6d35703a9",
  "principal": "box:reader",
  "redactedCaller": false,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

`knolo receipt cite`:
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-76857e7e96c25bc0e9ad814d8755780f95c88798fb41a74333b761c16ef62f8a",
  "pack": {
    "byteSha256": "0831db6b8b00f0455361366cac26fb71b95739c8a233361b66a4d48b999c93af",
    "stateRoot": "sha256-74ff324bd8f1a44b4a93736a2977807e2da07e00682374601047bbb6d35703a9"
  }
}
```

### Scenario 2 — Edition A (`policy-v1`, caller-redacted `--redact`, partial precedence `ABSTAIN`)

`knolo receipt verify`:
```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_2c2bf3abc8dc48dcbc1cb7a7",
  "byteSha256": "0831db6b8b00f0455361366cac26fb71b95739c8a233361b66a4d48b999c93af",
  "stateRoot": "sha256-74ff324bd8f1a44b4a93736a2977807e2da07e00682374601047bbb6d35703a9",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

`knolo receipt cite`:
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-631a0d0e90ea9390f56b7cf6ddddd231122ff301fef5854e4e582810477e70b8",
  "pack": {
    "byteSha256": "0831db6b8b00f0455361366cac26fb71b95739c8a233361b66a4d48b999c93af",
    "stateRoot": "sha256-74ff324bd8f1a44b4a93736a2977807e2da07e00682374601047bbb6d35703a9"
  }
}
```

### Scenario 3 — Edition B (`policy-v2`, hoisted explicit deny `R-090`)

`knolo receipt verify`:
```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_c747ec07000843bda73dd411",
  "byteSha256": "7ae19aca0653a6913008de5ab2ab9d6f89f3c64bbcfd9d240011c8b131f4df69",
  "stateRoot": "sha256-86440cdae9987e498f79f8200be325edb1f9245d352d4c8898f0243ec2e9bc33",
  "principal": "box:reader",
  "redactedCaller": false,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

`knolo receipt cite`:
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-087e1d5d3f9427dacd06dae0dad2640095520aee92bcde85b178d90e3ee16857",
  "pack": {
    "byteSha256": "7ae19aca0653a6913008de5ab2ab9d6f89f3c64bbcfd9d240011c8b131f4df69",
    "stateRoot": "sha256-86440cdae9987e498f79f8200be325edb1f9245d352d4c8898f0243ec2e9bc33"
  }
}
```

### Scenario 4 — Shared runbook (`--redact`, `ABSTAIN / CITED_RULE_NOT_RETRIEVED`)

`knolo receipt verify`:
```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_13857a922f7047fcaf8c25b2",
  "byteSha256": "7ae19aca0653a6913008de5ab2ab9d6f89f3c64bbcfd9d240011c8b131f4df69",
  "stateRoot": "sha256-86440cdae9987e498f79f8200be325edb1f9245d352d4c8898f0243ec2e9bc33",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

`knolo receipt cite`:
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-c72095f0fd70d947f603717c1487faad9a94456e26c4886d4a5d39e9bad592f9",
  "pack": {
    "byteSha256": "7ae19aca0653a6913008de5ab2ab9d6f89f3c64bbcfd9d240011c8b131f4df69",
    "stateRoot": "sha256-86440cdae9987e498f79f8200be325edb1f9245d352d4c8898f0243ec2e9bc33"
  }
}
```

Full outputs for all four scenarios, canary packet evaluations, and negative proofs are stored in [`proof/output.json`](./proof/output.json).

## License & Disclosure

- **License:** Apache License 2.0 ([`LICENSE`](./LICENSE)).
- **Privacy & Secret Safety:** Built exclusively from the `files` scope with `@knolo/box` (`export --license Apache-2.0`, never `--allow-private`). Verified with `@knolo/core`'s `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` returning `0` findings and `0` private scopes.
- **AI Disclosure:** Prepared with AI coding assistance and locally built, audited, and verified by `@newgodev` (the entrant who stands behind this Apache-2.0 submission for #294).
