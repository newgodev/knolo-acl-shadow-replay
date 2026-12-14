# 03. Implicit Default-Deny, Explicit Deny Hoisting, and Bastion Carve-Outs

License: Apache-2.0

Every production edge ACL must terminate with an explicit or implicit
default-deny rule at the lowest precedence (highest numeric priority, such as
`65535`). However, default-deny only catches packets that fall through all
preceding rules; it never rescues a packet already accepted by an overly broad
higher-priority `ALLOW`.

## Safe precedence tiers

Structure first-match policies into non-overlapping priority bands:

1. **Priority 10–59 (Tightly scoped authorized carve-outs):** `/32` host-pinned
   administrative bastions or health probes (for example, `10.99.0.5/32` to
   `10.20.0.10/32:5432`).
2. **Priority 60–99 (Explicit high-precedence deny barriers):** Emergency blocks
   and untrusted-zone deny barriers (for example, `DENY tcp 203.0.113.0/24 ->
   10.20.0.10/32:5432` at priority `90`) placed strictly above broad
   operational or maintenance allow rules.
3. **Priority 100–499 (Operational service allows):** Scoped application and
   maintenance traffic rules.
4. **Priority 65535 (Terminal default deny):** Catch-all `DENY any 0.0.0.0/0 ->
   0.0.0.0/0:0-65535`.

## Hoisting verification checklist

When hoisting a `DENY` rule above a broad `ALLOW` rule:

- Re-check that every authorized `/32` carve-out still matches at a priority
  strictly lower (higher precedence) than the hoisted `DENY`.
- Re-verify that zero untrusted addresses in the blocked range match any
  higher-priority `ALLOW`.
- Rebuild and re-pin the Knowledge Image so the new `sha256` and `stateRoot`
  distinguish the remediated policy edition from the flawed edition.
