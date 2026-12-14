# 02. CIDR Overlap, Containment, and Host-Count Math

License: Apache-2.0

Two IPv4 CIDR blocks overlap if and only if one is a subnet of (or identical
to) the other. Because CIDR prefixes align on powers of two, partial straddling
cannot occur: if prefix lengths satisfy `p1 <= p2`, then `C1` and `C2` overlap
if and only if masking both network addresses by `p1` yields the same 32-bit
prefix.

## Exact 32-bit interval representation

Convert an IPv4 CIDR `a.b.c.d/p` (`0 <= p <= 32`) into an inclusive unsigned
32-bit integer interval `[start, end]`:

- `mask = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0`
- `start = (ipInt & mask) >>> 0`
- `size = 2^(32 - p)` (computed with exact 64-bit `BigInt` or `Number` up to
  `2^32`)
- `end = start + size - 1`

Two CIDRs `[s1, e1]` and `[s2, e2]` intersect when `max(s1, s2) <= min(e1, e2)`.
The exact overlap count is `min(e1, e2) - max(s1, s2) + 1`, and the canonical
lowest witness IP is `max(s1, s2)`.

## Worked shadowing example (documentation range RFC 5737)

- Broad deny block: `203.0.113.0/24` spans `[203.0.113.0, 203.0.113.255]`
  (256 addresses).
- Earlier maintenance allow block: `203.0.113.64/26` spans
  `[203.0.113.64, 203.0.113.127]` (64 addresses).
- Because `203.0.113.64/26` is strictly contained inside `203.0.113.0/24`,
  placing an `ALLOW` rule for `203.0.113.64/26` at priority `100` ahead of a
  `DENY` rule for `203.0.113.0/24` at priority `200` leaves exactly **64 of
  256** addresses reachable, starting at witness address `203.0.113.64`.
