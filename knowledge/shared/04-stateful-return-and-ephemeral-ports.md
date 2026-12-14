# 04. Stateful Conntrack vs Stateless NACL Return-Traffic Asymmetry

License: Apache-2.0

Stateless network ACLs evaluate inbound and outbound packets independently,
whereas stateful firewalls and security groups track established flows in a
connection table.

## Ephemeral port trap

When an internal client connects to a remote TCP service on port `443`, return
packets arrive on a high ephemeral port (`1024-65535` or `32768-60999`). A
stateless inbound ACL that denies all non-service ports without an explicit
ephemeral return-port rule breaks outbound TLS and package fetches.

## Asymmetric bypass trap

Conversely, opening inbound TCP `1024-65535` on a stateless NACL to permit
return traffic can inadvertently expose high-port internal databases or
management endpoints (such as `5432`, `6379`, or `9200`) unless either:

- An explicit higher-priority `DENY` shields those exact service ports before
  the broad ephemeral rule, or
- Return traffic is restricted to TCP packets with the `ACK` flag set (or
  handled by a stateful layer behind the stateless edge).
