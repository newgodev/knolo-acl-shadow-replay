# 01. First-Match ACL Shadowing Invariant

License: Apache-2.0

In an ordered first-match access control list (network ACL, edge firewall,
router filter, or WAF priority table), rules are evaluated strictly in
ascending priority order. The first rule whose protocol, source CIDR,
destination CIDR, and destination port range match a packet decides the
packet's fate immediately. Lower-priority rules are never reached for that
packet.

## Shadowing definitions

Let rule `A` have strictly higher precedence than rule `B`
(`A.priority < B.priority`), and let `S(R)` denote the set of packets matched
by rule `R`.

- **Complete shadowing:** `S(B)` is a subset of the union of `S(A_i)` over all
  higher-priority rules `A_i` with `A_i.priority < B.priority`. Rule `B` is
  dead code and never fires for any packet.
- **Partial shadowing (bypass):** `S(A) intersect S(B)` is non-empty and
  `A.action !== B.action`. Even when `B` is an explicit `DENY` rule, every
  packet in `S(A) intersect S(B)` still takes `A.action` (for example,
  `ALLOW`).

## Operational review rule

Never certify that a destination service is blocked solely because a `DENY`
rule exists in the policy table. An agent must:

1. Identify the target query domain (protocol, source CIDR, destination CIDR,
   and port range).
2. Inspect **every** rule whose priority is strictly less than the cited `DENY`
   rule (`priority < deny.priority`).
3. Verify that the intersection of every higher-priority `ALLOW` rule with the
   untrusted source domain is empty.
4. If any packet lies in that intersection, emit a concrete witness packet
   `(protocol, srcIp, dstIp, dstPort)` and report `SHADOWED_BYPASS` rather than
   `BLOCKED`.
