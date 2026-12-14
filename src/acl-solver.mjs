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
    const rawOct = m[i];
    if (rawOct.length > 1 && rawOct.startsWith('0')) {
      throw new Error(`Invalid IPv4 octet with leading zero in ${ip}`);
    }
    const oct = Number(rawOct);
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
  const rawPrefix = m[5];
  if (rawPrefix.length > 1 && rawPrefix.startsWith('0')) {
    throw new Error(`Invalid CIDR prefix with leading zero in ${cidr}`);
  }
  const prefix = Number(rawPrefix);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`Invalid CIDR prefix length in ${cidr}`);
  }
  const rawIp = parseIpv4(`${m[1]}.${m[2]}.${m[3]}.${m[4]}`);
  const mask =
    prefix === 0 ? 0n : (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;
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

function validatePacketProtocol(protocol) {
  if (protocol !== 'tcp' && protocol !== 'udp') {
    throw new Error(
      `Invalid packet/query protocol: ${String(protocol)} (expected "tcp" or "udp")`
    );
  }
  return protocol;
}

function validatePort(portValue) {
  const port = Number(portValue);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid destination port: ${portValue}`);
  }
  return port;
}

function protocolMatches(ruleProto, pktProto) {
  return ruleProto === 'any' || ruleProto === pktProto;
}

function validateRules(rules) {
  if (!Array.isArray(rules) || rules.length === 0) {
    throw new Error('Policy rules must be a non-empty array');
  }
  const seenPriorities = new Set();
  const seenIds = new Set();
  const normalized = rules.map((r) => {
    if (!r || typeof r !== 'object') {
      throw new Error('Policy rule must be an object');
    }
    if (typeof r.id !== 'string' || r.id.trim().length === 0) {
      throw new Error(`Invalid rule id: ${String(r.id)}`);
    }
    if (seenIds.has(r.id)) {
      throw new Error(`Duplicate rule id: ${r.id}`);
    }
    seenIds.add(r.id);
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
  const protocol = validatePacketProtocol(packet?.protocol);
  const srcIp = parseIpv4(packet?.srcIp);
  const dstIp = parseIpv4(packet?.dstIp);
  const port = validatePort(packet?.dstPort);
  for (const rule of ordered) {
    if (
      protocolMatches(rule.protocol, protocol) &&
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

function partitionSourceIntervals(ordered, { protocol, querySrc, targetDst, port }) {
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

  return { matchedSegments, remaining };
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
  const validProtocol = validatePacketProtocol(protocol);
  const querySrc = parseCidr(srcCidr);
  const targetDst = parseIpv4(dstIp);
  const normalizedDstIp = formatIpv4(targetDst);
  const port = validatePort(dstPort);

  const { matchedSegments, remaining } = partitionSourceIntervals(ordered, {
    protocol: validProtocol,
    querySrc,
    targetDst,
    port,
  });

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

  matchedSegments.sort((a, b) =>
    a.start < b.start ? -1 : a.start > b.start ? 1 : 0
  );

  let allowedCount = 0;
  let deniedCount = 0;
  let firstBypass = null;
  for (const seg of matchedSegments) {
    if (seg.action === 'ALLOW') {
      allowedCount += seg.count;
      if (!firstBypass) {
        firstBypass = {
          protocol: validProtocol,
          srcIp: formatIpv4(seg.start),
          dstIp: normalizedDstIp,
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
    query: {
      protocol: validProtocol,
      srcCidr: querySrc.cidr,
      dstIp: normalizedDstIp,
      dstPort: port,
    },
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
 * Even when a Knolo receipt verifies cleanly, certifying BLOCKED requires:
 *   1. The cited DENY rule itself was retrieved.
 *   2. Every higher-priority rule preceding the cited rule was retrieved.
 *   3. If rules up to the cited priority do not cover the entire query source
 *      CIDR, every lower-priority rule that could match the uncovered tail was
 *      also retrieved (the gate never peeks at unretrieved rules).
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
  const validProtocol = validatePacketProtocol(query?.protocol);
  const querySrc = parseCidr(query?.srcCidr);
  const targetDst = parseIpv4(query?.dstIp);
  const port = validatePort(query?.dstPort);

  const cited = ordered.find((r) => r.id === citedRuleId);
  if (!cited) {
    return {
      decision: 'ABSTAIN',
      reason: 'CITED_RULE_NOT_IN_POLICY',
      citedRuleId,
    };
  }
  const retrievedSet = new Set(retrievedRuleIds ?? []);
  if (!retrievedSet.has(citedRuleId)) {
    return {
      decision: 'ABSTAIN',
      reason: 'CITED_RULE_NOT_RETRIEVED',
      citedRuleId,
    };
  }
  if (cited.action !== 'DENY') {
    return {
      decision: 'ABSTAIN',
      reason: 'CITED_RULE_NOT_DENY',
      citedRuleId,
      citedAction: cited.action,
    };
  }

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

  // Check whether rules with priority <= cited.priority already decide every
  // source IP in query.srcCidr. If any tail remains undecided, every
  // lower-priority rule must also have been retrieved before deciding.
  const prefixRules = ordered.filter((r) => r.priority <= cited.priority);
  const { remaining: uncoveredTail } = partitionSourceIntervals(prefixRules, {
    protocol: validProtocol,
    querySrc,
    targetDst,
    port,
  });
  if (uncoveredTail.length > 0) {
    const missingFollowing = ordered
      .filter((r) => r.priority > cited.priority && !retrievedSet.has(r.id))
      .map((r) => r.id);
    if (missingFollowing.length > 0) {
      return {
        decision: 'ABSTAIN',
        reason: 'INCOMPLETE_COVERAGE_WINDOW',
        citedRuleId,
        citedPriority: cited.priority,
        missingLowerPriorityRules: missingFollowing,
      };
    }
  }

  // Evaluate strictly against the retrieved rules (never peeking at unretrieved rules).
  const retrievedRulesOnly = fullPolicyRules.filter((r) =>
    retrievedSet.has(r.id)
  );
  const analysis = analyzeSourceBlockAccess(retrievedRulesOnly, query);
  const reason =
    analysis.verdict === 'BLOCKED'
      ? 'COMPLETE_PRECEDENCE_VERIFIED_BLOCKED'
      : analysis.bypassWitness.matchedPriority < cited.priority
        ? 'HIGHER_PRIORITY_ALLOW_SHADOWS_DENY'
        : 'LOWER_PRIORITY_ALLOW_MATCHES_UNCOVERED_RANGE';
  return {
    decision: analysis.verdict,
    reason,
    citedRuleId,
    analysis,
  };
}
