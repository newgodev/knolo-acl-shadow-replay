// Independent zero-dependency exact IPv4 CIDR/port first-match ACL solver.
// Apache-2.0.

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

export function parseIpv4(ip) {
  if (typeof ip !== 'string') throw new Error(`Invalid IPv4: ${String(ip)}`);
  const m = IPV4_RE.exec(ip.trim());
  if (!m) throw new Error(`Invalid IPv4 syntax: ${ip}`);
  let out = 0n;
  for (let i = 1; i <= 4; i++) {
    const oct = Number(m[i]);
    if (!Number.isInteger(oct) || oct < 0 || oct > 255) {
      throw new Error(`Invalid IPv4 octet in ${ip}`);
    }
    out = (out << 8n) | BigInt(oct);
  }
  return out;
}

export function formatIpv4(val) {
  const n = BigInt(val);
  if (n < 0n || n > 0xffffffffn) {
    throw new Error(`IPv4 out of 32-bit unsigned range: ${val}`);
  }
  return [
    Number((n >> 24n) & 255n),
    Number((n >> 16n) & 255n),
    Number((n >> 8n) & 255n),
    Number(n & 255n),
  ].join('.');
}

export function parseCidr(cidr) {
  if (typeof cidr !== 'string') throw new Error(`Invalid CIDR: ${String(cidr)}`);
  const m = CIDR_RE.exec(cidr.trim());
  if (!m) throw new Error(`Invalid CIDR syntax: ${cidr}`);
  const prefix = Number(m[5]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`Invalid CIDR prefix length in ${cidr}`);
  }
  const rawIp = parseIpv4(`${m[1]}.${m[2]}.${m[3]}.${m[4]}`);
  const mask = prefix === 0 ? 0n : (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;
  const start = rawIp & mask;
  const size = 1n << BigInt(32 - prefix);
  const end = start + size - 1n;
  return { cidr: `${formatIpv4(start)}/${prefix}`, prefix, start, end, size };
}

export function intersectRange(a, b) {
  const start = a.start > b.start ? a.start : b.start;
  const end = a.end < b.end ? a.end : b.end;
  if (start > end) return null;
  return { start, end, size: end - start + 1n };
}

function protocolMatches(ruleProto, pktProto) {
  return ruleProto === 'any' || ruleProto === pktProto;
}

function validateRules(rules) {
  if (!Array.isArray(rules) || rules.length === 0) {
    throw new Error('Policy rules must be a non-empty array');
  }
  const seenPriorities = new Set();
  const normalized = rules.map((r) => {
    if (!Number.isInteger(r.priority) || r.priority < 0 || r.priority > 65535) {
      throw new Error(`Invalid priority on rule ${r.id}`);
    }
    if (seenPriorities.has(r.priority)) {
      throw new Error(`Duplicate priority ${r.priority} on rule ${r.id}`);
    }
    seenPriorities.add(r.priority);
    if (r.action !== 'ALLOW' && r.action !== 'DENY') {
      throw new Error(`Invalid action ${r.action} on rule ${r.id}`);
    }
    if (r.protocol !== 'tcp' && r.protocol !== 'udp' && r.protocol !== 'any') {
      throw new Error(`Invalid protocol ${r.protocol} on rule ${r.id}`);
    }
    if (
      !Number.isInteger(r.portMin) ||
      !Number.isInteger(r.portMax) ||
      r.portMin < 0 ||
      r.portMax > 65535 ||
      r.portMin > r.portMax
    ) {
      throw new Error(`Invalid port range on rule ${r.id}`);
    }
    return {
      ...r,
      src: parseCidr(r.srcCidr),
      dst: parseCidr(r.dstCidr),
    };
  });
  return normalized.sort((a, b) => a.priority - b.priority);
}

/**
 * Evaluates a single concrete packet against ordered first-match rules.
 */
export function evaluatePacket(rules, packet) {
  const ordered = validateRules(rules);
  const srcIp = parseIpv4(packet.srcIp);
  const dstIp = parseIpv4(packet.dstIp);
  const port = Number(packet.dstPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid destination port: ${packet.dstPort}`);
  }
  for (const rule of ordered) {
    if (
      protocolMatches(rule.protocol, packet.protocol) &&
      srcIp >= rule.src.start &&
      srcIp <= rule.src.end &&
      dstIp >= rule.dst.start &&
      dstIp <= rule.dst.end &&
      port >= rule.portMin &&
      port <= rule.portMax
    ) {
      return {
        action: rule.action,
        matchedRuleId: rule.id,
        matchedPriority: rule.priority,
      };
    }
  }
  return {
    action: 'DENY',
    matchedRuleId: 'IMPLICIT_DEFAULT_DENY',
    matchedPriority: 65536,
  };
}

/**
 * Exact interval partitioning over source IPv4 addresses for a fixed destination
 * host, protocol, and port. Returns total allowed vs denied counts and the
 * canonical lowest bypass witness packet if any source IP is allowed.
 */
export function analyzeSourceBlockAccess(
  rules,
  { protocol, srcCidr, dstIp, dstPort }
) {
  const ordered = validateRules(rules);
  const querySrc = parseCidr(srcCidr);
  const targetDst = parseIpv4(dstIp);
  const port = Number(dstPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid destination port: ${dstPort}`);
  }

  // Remaining undecided disjoint source intervals [start, end]
  let remaining = [{ start: querySrc.start, end: querySrc.end }];
  const matchedSegments = [];

  for (const rule of ordered) {
    if (remaining.length === 0) break;
    if (
      !protocolMatches(rule.protocol, protocol) ||
      targetDst < rule.dst.start ||
      targetDst > rule.dst.end ||
      port < rule.portMin ||
      port > rule.portMax
    ) {
      continue;
    }
    const nextRemaining = [];
    for (const seg of remaining) {
      const ov = intersectRange(seg, rule.src);
      if (!ov) {
        nextRemaining.push(seg);
        continue;
      }
      matchedSegments.push({
        start: ov.start,
        end: ov.end,
        count: Number(ov.size),
        action: rule.action,
        ruleId: rule.id,
        priority: rule.priority,
      });
      if (seg.start < ov.start) {
        nextRemaining.push({ start: seg.start, end: ov.start - 1n });
      }
      if (ov.end < seg.end) {
        nextRemaining.push({ start: ov.end + 1n, end: seg.end });
      }
    }
    remaining = nextRemaining;
  }

  for (const seg of remaining) {
    matchedSegments.push({
      start: seg.start,
      end: seg.end,
      count: Number(seg.end - seg.start + 1n),
      action: 'DENY',
      ruleId: 'IMPLICIT_DEFAULT_DENY',
      priority: 65536,
    });
  }

  matchedSegments.sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));

  let allowedCount = 0;
  let deniedCount = 0;
  let firstBypass = null;
  for (const seg of matchedSegments) {
    if (seg.action === 'ALLOW') {
      allowedCount += seg.count;
      if (!firstBypass) {
        firstBypass = {
          protocol,
          srcIp: formatIpv4(seg.start),
          dstIp,
          dstPort: port,
          matchedRuleId: seg.ruleId,
          matchedPriority: seg.priority,
          bypassRange: `${formatIpv4(seg.start)}-${formatIpv4(seg.end)}`,
        };
      }
    } else {
      deniedCount += seg.count;
    }
  }

  const totalCount = Number(querySrc.size);
  const verdict = allowedCount === 0 ? 'BLOCKED' : 'SHADOWED_BYPASS';

  return {
    verdict,
    query: { protocol, srcCidr: querySrc.cidr, dstIp, dstPort: port },
    totalAddresses: totalCount,
    allowedAddresses: allowedCount,
    deniedAddresses: deniedCount,
    bypassWitness: firstBypass,
    segments: matchedSegments.map((s) => ({
      range: `${formatIpv4(s.start)}-${formatIpv4(s.end)}`,
      count: s.count,
      action: s.action,
      ruleId: s.ruleId,
      priority: s.priority,
    })),
  };
}

/**
 * Policy gate enforcing Knolo's "receipt is integrity, not proof" contract.
 * Even when a Knolo receipt verifies cleanly, certifying BLOCKED requires
 * complete visibility of all higher-priority rules preceding the cited DENY.
 */
export function evaluateAgentGate({
  receiptVerified,
  citedRuleId,
  retrievedRuleIds,
  fullPolicyRules,
  query,
}) {
  if (!receiptVerified) {
    return {
      decision: 'REJECT',
      reason: 'RECEIPT_VERIFICATION_FAILED',
    };
  }
  const ordered = validateRules(fullPolicyRules);
  const cited = ordered.find((r) => r.id === citedRuleId);
  if (!cited) {
    return {
      decision: 'ABSTAIN',
      reason: 'CITED_RULE_NOT_IN_POLICY',
    };
  }
  const retrievedSet = new Set(retrievedRuleIds ?? []);
  const requiredPreceding = ordered
    .filter((r) => r.priority < cited.priority)
    .map((r) => r.id);
  const missingPreceding = requiredPreceding.filter((id) => !retrievedSet.has(id));
  if (missingPreceding.length > 0) {
    return {
      decision: 'ABSTAIN',
      reason: 'INCOMPLETE_PRECEDENCE_WINDOW',
      citedRuleId,
      citedPriority: cited.priority,
      missingHigherPriorityRules: missingPreceding,
    };
  }

  const analysis = analyzeSourceBlockAccess(fullPolicyRules, query);
  return {
    decision: analysis.verdict,
    reason:
      analysis.verdict === 'BLOCKED'
        ? 'COMPLETE_PRECEDENCE_VERIFIED_BLOCKED'
        : 'HIGHER_PRIORITY_ALLOW_SHADOWS_DENY',
    citedRuleId,
    analysis,
  };
}
