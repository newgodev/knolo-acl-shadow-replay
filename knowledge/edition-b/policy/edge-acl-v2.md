# Edge ACL Policy Specification — Edition B (`policy-v2`)

License: Apache-2.0
Status: Synthetic fixture (RFC 5737 documentation CIDRs and RFC 1918 private addresses only).

Remediated first-match ingress table for edge gateway `gw-edge-sim-01`,
hoisting the untrusted external database deny rule (`R-090`) above the broad
maintenance allow rule (`R-100`) while keeping authorized bastion `R-050` and
internal app tier `R-080` ahead of the deny barrier.

## Ordered Rule Table (`policy-v2`)

| Rule ID | Priority | Action | Protocol | Source CIDR | Destination CIDR | Port Range | Rationale |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| `R-050` | 50 | `ALLOW` | `tcp` | `10.99.0.5/32` | `10.20.0.10/32` | `5432-5432` | Authorized jump bastion to primary database |
| `R-080` | 80 | `ALLOW` | `tcp` | `10.20.1.0/24` | `10.20.0.10/32` | `5432-5432` | Internal application tier to primary database |
| `R-090` | 90 | `DENY` | `tcp` | `203.0.113.0/24` | `10.20.0.10/32` | `5432-5432` | Hoisted explicit deny: block external database port 5432 before maintenance rule |
| `R-100` | 100 | `ALLOW` | `tcp` | `203.0.113.64/26` | `10.20.0.0/16` | `5432-5432` | Legacy vendor maintenance window subnet (blocked on 10.20.0.10 by R-090) |
| `R-150` | 150 | `ALLOW` | `tcp` | `203.0.113.0/24` | `10.20.0.20/32` | `443-443` | Public HTTPS ingress to web proxy |
| `R-250` | 250 | `ALLOW` | `tcp` | `10.99.0.0/24` | `10.20.0.0/16` | `22-22` | Administrative SSH from management subnet |
| `R-300` | 300 | `DENY` | `tcp` | `0.0.0.0/0` | `10.20.0.0/16` | `22-22` | Block external SSH to internal tier |
| `R-65535` | 65535 | `DENY` | `any` | `0.0.0.0/0` | `0.0.0.0/0` | `0-65535` | Implicit-equivalent terminal default deny |

## Remediated Invariant in Edition B (`policy-v2`)

Hoisting `R-090` to priority `90` eliminates the shadowing bypass: `0` of `256`
addresses in `203.0.113.0/24` can reach `10.20.0.10:5432`, while authorized
bastion `10.99.0.5/32` still matches `R-050` at priority `50`.
