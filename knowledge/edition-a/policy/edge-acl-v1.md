# Edge ACL Policy Specification — Edition A (`policy-v1`)

License: Apache-2.0
Status: Synthetic fixture (RFC 5737 documentation CIDRs and RFC 1918 private addresses only).

First-match ingress table for edge gateway `gw-edge-sim-01`, protecting
internal database host `10.20.0.10/32` (TCP port `5432`) and application tier
`10.20.0.0/16`.

## Ordered Rule Table (`policy-v1`)

| Rule ID | Priority | Action | Protocol | Source CIDR | Destination CIDR | Port Range | Rationale |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| `R-050` | 50 | `ALLOW` | `tcp` | `10.99.0.5/32` | `10.20.0.10/32` | `5432-5432` | Authorized jump bastion to primary database |
| `R-080` | 80 | `ALLOW` | `tcp` | `10.20.1.0/24` | `10.20.0.10/32` | `5432-5432` | Internal application tier to primary database |
| `R-100` | 100 | `ALLOW` | `tcp` | `203.0.113.64/26` | `10.20.0.0/16` | `5432-5432` | Legacy vendor maintenance window subnet (broad destination) |
| `R-150` | 150 | `ALLOW` | `tcp` | `203.0.113.0/24` | `10.20.0.20/32` | `443-443` | Public HTTPS ingress to web proxy |
| `R-200` | 200 | `DENY` | `tcp` | `203.0.113.0/24` | `10.20.0.10/32` | `5432-5432` | Block external database port 5432 access from untrusted edge range |
| `R-250` | 250 | `ALLOW` | `tcp` | `10.99.0.0/24` | `10.20.0.0/16` | `22-22` | Administrative SSH from management subnet |
| `R-300` | 300 | `DENY` | `tcp` | `0.0.0.0/0` | `10.20.0.0/16` | `22-22` | Block external SSH to internal tier |
| `R-65535` | 65535 | `DENY` | `any` | `0.0.0.0/0` | `0.0.0.0/0` | `0-65535` | Implicit-equivalent terminal default deny |

## Known Defect in Edition A (`policy-v1`)

Rule `R-200` (`priority 200`) intends to block external database access from
`203.0.113.0/24` to `10.20.0.10/32:5432`, but rule `R-100` (`priority 100`)
matches `203.0.113.64/26 -> 10.20.0.0/16:5432` first and shadows 64 IPv4
addresses (`203.0.113.64` through `203.0.113.127`).
