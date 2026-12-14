import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  analyzeSourceBlockAccess,
  evaluateAgentGate,
  evaluatePacket,
  formatIpv4,
  parseCidr,
  parseIpv4,
} from '../src/acl-solver.mjs';
import { buildAllPacks } from '../scripts/build-packs.mjs';
import { runPackAudit, scanTextForLeaks } from '../scripts/audit-pack.mjs';
import { runReplay } from '../scripts/replay.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const cliBin = path.join(repoRoot, 'node_modules/@knolo/cli/bin/knolo.mjs');

test('CIDR parser handles /0, /24, /26, /32, non-canonical host bits, and rejects malformed inputs', () => {
  const all = parseCidr('0.0.0.0/0');
  assert.equal(all.start, 0n);
  assert.equal(all.end, 0xffffffffn);
  assert.equal(all.size, 4294967296n);

  const single = parseCidr('10.99.0.5/32');
  assert.equal(single.start, parseIpv4('10.99.0.5'));
  assert.equal(single.end, single.start);
  assert.equal(single.size, 1n);

  const sub = parseCidr('203.0.113.64/26');
  assert.equal(formatIpv4(sub.start), '203.0.113.64');
  assert.equal(formatIpv4(sub.end), '203.0.113.127');
  assert.equal(sub.size, 64n);

  // Non-canonical CIDR input normalizes cleanly to network address
  const nonCanonical = parseCidr('203.0.113.77/26');
  assert.equal(nonCanonical.cidr, '203.0.113.64/26');
  assert.equal(nonCanonical.start, sub.start);
  assert.equal(nonCanonical.end, sub.end);

  assert.throws(() => parseCidr('203.0.113.0/33'));
  assert.throws(() => parseCidr('203.0.113.0/08'));
  assert.throws(() => parseCidr('999.0.0.1/24'));
  assert.throws(() => parseIpv4('010.0.0.1'));
  assert.throws(() => parseIpv4('not-an-ip'));
});

test('solver rejects invalid packet protocols, duplicate rule IDs, and blank rule IDs', async () => {
  const policyV1 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v1.json'), 'utf8')
  );
  for (const badProto of ['TCP', 'UDP', 'icmp', 'any', '', undefined, null]) {
    assert.throws(
      () =>
        evaluatePacket(policyV1.rules, {
          protocol: badProto,
          srcIp: '203.0.113.64',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
      /Invalid packet\/query protocol/
    );
    assert.throws(
      () =>
        analyzeSourceBlockAccess(policyV1.rules, {
          protocol: badProto,
          srcCidr: '203.0.113.0/24',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
      /Invalid packet\/query protocol/
    );
  }

  assert.throws(
    () =>
      evaluatePacket(
        [
          {
            id: 'DUP',
            priority: 10,
            action: 'DENY',
            protocol: 'tcp',
            srcCidr: '0.0.0.0/0',
            dstCidr: '0.0.0.0/0',
            portMin: 0,
            portMax: 65535,
          },
          {
            id: 'DUP',
            priority: 20,
            action: 'ALLOW',
            protocol: 'tcp',
            srcCidr: '0.0.0.0/0',
            dstCidr: '0.0.0.0/0',
            portMin: 0,
            portMax: 65535,
          },
        ],
        {
          protocol: 'tcp',
          srcIp: '203.0.113.1',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }
      ),
    /Duplicate rule id/
  );

  assert.throws(
    () =>
      evaluatePacket(
        [
          {
            id: '   ',
            priority: 10,
            action: 'DENY',
            protocol: 'tcp',
            srcCidr: '0.0.0.0/0',
            dstCidr: '0.0.0.0/0',
            portMin: 0,
            portMax: 65535,
          },
        ],
        {
          protocol: 'tcp',
          srcIp: '203.0.113.1',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }
      ),
    /Invalid rule id/
  );
});

test('overlapping multi-port ranges and mixed udp/any rules match exhaustive 256-IP oracle', () => {
  const mixedRules = [
    {
      id: 'U-010',
      priority: 10,
      action: 'DENY',
      protocol: 'udp',
      srcCidr: '198.51.100.32/28', // 16 IPs (.32-.47)
      dstCidr: '10.30.0.5/32',
      portMin: 5000,
      portMax: 5050,
    },
    {
      id: 'U-020',
      priority: 20,
      action: 'ALLOW',
      protocol: 'any',
      srcCidr: '198.51.100.16/26', // normalizes to .0-.63 (64 IPs)
      dstCidr: '10.30.0.0/24',
      portMin: 5020,
      portMax: 5100,
    },
    {
      id: 'U-030',
      priority: 30,
      action: 'ALLOW',
      protocol: 'tcp',
      srcCidr: '198.51.100.0/24',
      dstCidr: '10.30.0.5/32',
      portMin: 5000,
      portMax: 5100,
    },
    {
      id: 'U-999',
      priority: 999,
      action: 'DENY',
      protocol: 'any',
      srcCidr: '0.0.0.0/0',
      dstCidr: '0.0.0.0/0',
      portMin: 0,
      portMax: 65535,
    },
  ];

  // Test UDP on port 5025 (overlap of U-010 and U-020): .32-.47 denied by U-010,
  // .0-.31 and .48-.63 (48 IPs) allowed by U-020 (any), .64-.255 denied by U-999
  let oracleUdpAllow = 0;
  let oracleUdpDeny = 0;
  for (let host = 0; host < 256; host++) {
    const r = evaluatePacket(mixedRules, {
      protocol: 'udp',
      srcIp: `198.51.100.${host}`,
      dstIp: '10.30.0.5',
      dstPort: 5025,
    });
    if (r.action === 'ALLOW') oracleUdpAllow++;
    else oracleUdpDeny++;
  }
  const solUdp = analyzeSourceBlockAccess(mixedRules, {
    protocol: 'udp',
    srcCidr: '198.51.100.99/24',
    dstIp: ' 10.30.0.5 ',
    dstPort: 5025,
  });
  assert.equal(solUdp.query.srcCidr, '198.51.100.0/24');
  assert.equal(solUdp.query.dstIp, '10.30.0.5');
  assert.equal(solUdp.allowedAddresses, oracleUdpAllow);
  assert.equal(solUdp.deniedAddresses, oracleUdpDeny);
  assert.equal(solUdp.allowedAddresses, 48);
  assert.equal(solUdp.deniedAddresses, 208);
  assert.equal(solUdp.bypassWitness.srcIp, '198.51.100.0');
  assert.equal(solUdp.bypassWitness.matchedRuleId, 'U-020');

  // Test TCP on port 5025: U-010 (udp) skipped, U-020 allows .0-.63, U-030 allows .64-.255 => 256/256 allowed
  const solTcp = analyzeSourceBlockAccess(mixedRules, {
    protocol: 'tcp',
    srcCidr: '198.51.100.0/24',
    dstIp: '10.30.0.5',
    dstPort: 5025,
  });
  assert.equal(solTcp.allowedAddresses, 256);
  assert.equal(solTcp.deniedAddresses, 0);
});

test('exhaustive 256-IP oracle matches interval solver on Edition A and Edition B', async () => {
  const policyV1 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v1.json'), 'utf8')
  );
  const policyV2 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v2.json'), 'utf8')
  );

  const query = {
    protocol: 'tcp',
    srcCidr: '203.0.113.0/24',
    dstIp: '10.20.0.10',
    dstPort: 5432,
  };

  let v1Allow = 0;
  let v1Deny = 0;
  let v2Allow = 0;
  let v2Deny = 0;
  for (let host = 0; host < 256; host++) {
    const srcIp = `203.0.113.${host}`;
    const r1 = evaluatePacket(policyV1.rules, {
      protocol: 'tcp',
      srcIp,
      dstIp: '10.20.0.10',
      dstPort: 5432,
    });
    if (r1.action === 'ALLOW') {
      v1Allow++;
      assert.equal(r1.matchedRuleId, 'R-100');
      assert.ok(host >= 64 && host <= 127);
    } else {
      v1Deny++;
      assert.equal(r1.matchedRuleId, 'R-200');
    }

    const r2 = evaluatePacket(policyV2.rules, {
      protocol: 'tcp',
      srcIp,
      dstIp: '10.20.0.10',
      dstPort: 5432,
    });
    if (r2.action === 'ALLOW') v2Allow++;
    else {
      v2Deny++;
      assert.equal(r2.matchedRuleId, 'R-090');
    }
  }

  assert.equal(v1Allow, 64);
  assert.equal(v1Deny, 192);
  assert.equal(v2Allow, 0);
  assert.equal(v2Deny, 256);

  const sol1 = analyzeSourceBlockAccess(policyV1.rules, query);
  assert.equal(sol1.verdict, 'SHADOWED_BYPASS');
  assert.equal(sol1.allowedAddresses, 64);
  assert.equal(sol1.deniedAddresses, 192);
  assert.equal(sol1.bypassWitness.srcIp, '203.0.113.64');
  assert.equal(sol1.bypassWitness.matchedRuleId, 'R-100');

  const sol2 = analyzeSourceBlockAccess(policyV2.rules, query);
  assert.equal(sol2.verdict, 'BLOCKED');
  assert.equal(sol2.allowedAddresses, 0);
  assert.equal(sol2.deniedAddresses, 256);
  assert.equal(sol2.bypassWitness, null);

  for (const pol of [policyV1, policyV2]) {
    const bastion = evaluatePacket(pol.rules, {
      protocol: 'tcp',
      srcIp: '10.99.0.5',
      dstIp: '10.20.0.10',
      dstPort: 5432,
    });
    assert.equal(bastion.action, 'ALLOW');
    assert.equal(bastion.matchedRuleId, 'R-050');
  }
});

test('policy gate enforces receipt integrity, cited rule presence, DENY action, precedence window, and tail coverage', async () => {
  const policyV1 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v1.json'), 'utf8')
  );
  const query = {
    protocol: 'tcp',
    srcCidr: '203.0.113.0/24',
    dstIp: '10.20.0.10',
    dstPort: 5432,
  };

  const partial = evaluateAgentGate({
    receiptVerified: true,
    citedRuleId: 'R-200',
    retrievedRuleIds: ['R-200'],
    fullPolicyRules: policyV1.rules,
    query,
  });
  assert.equal(partial.decision, 'ABSTAIN');
  assert.equal(partial.reason, 'INCOMPLETE_PRECEDENCE_WINDOW');
  assert.deepEqual(partial.missingHigherPriorityRules, [
    'R-050',
    'R-080',
    'R-100',
    'R-150',
  ]);

  // Cited rule itself was never retrieved -> must ABSTAIN
  const missingCited = evaluateAgentGate({
    receiptVerified: true,
    citedRuleId: 'R-200',
    retrievedRuleIds: ['R-050', 'R-080', 'R-100', 'R-150'],
    fullPolicyRules: policyV1.rules,
    query,
  });
  assert.equal(missingCited.decision, 'ABSTAIN');
  assert.equal(missingCited.reason, 'CITED_RULE_NOT_RETRIEVED');

  // Citing an ALLOW rule to certify a block -> must ABSTAIN
  const allowCited = evaluateAgentGate({
    receiptVerified: true,
    citedRuleId: 'R-100',
    retrievedRuleIds: policyV1.rules.map((r) => r.id),
    fullPolicyRules: policyV1.rules,
    query,
  });
  assert.equal(allowCited.decision, 'ABSTAIN');
  assert.equal(allowCited.reason, 'CITED_RULE_NOT_DENY');

  // Narrow DENY (/25) with unretrieved lower-priority rules -> must ABSTAIN (never peek at unretrieved rules)
  const narrowSplitAllow = [
    {
      id: 'R-090',
      priority: 90,
      action: 'DENY',
      protocol: 'tcp',
      srcCidr: '203.0.113.0/25',
      dstCidr: '10.20.0.10/32',
      portMin: 5432,
      portMax: 5432,
    },
    {
      id: 'R-100',
      priority: 100,
      action: 'ALLOW',
      protocol: 'tcp',
      srcCidr: '203.0.113.128/25',
      dstCidr: '10.20.0.10/32',
      portMin: 5432,
      portMax: 5432,
    },
  ];
  const unretrievedTailAllow = evaluateAgentGate({
    receiptVerified: true,
    citedRuleId: 'R-090',
    retrievedRuleIds: ['R-090'],
    fullPolicyRules: narrowSplitAllow,
    query,
  });
  assert.equal(unretrievedTailAllow.decision, 'ABSTAIN');
  assert.equal(unretrievedTailAllow.reason, 'INCOMPLETE_COVERAGE_WINDOW');
  assert.deepEqual(unretrievedTailAllow.missingLowerPriorityRules, ['R-100']);

  // Once the lower-priority ALLOW is retrieved too, gate reports exact bypass reason
  const retrievedTailAllow = evaluateAgentGate({
    receiptVerified: true,
    citedRuleId: 'R-090',
    retrievedRuleIds: ['R-090', 'R-100'],
    fullPolicyRules: narrowSplitAllow,
    query,
  });
  assert.equal(retrievedTailAllow.decision, 'SHADOWED_BYPASS');
  assert.equal(
    retrievedTailAllow.reason,
    'LOWER_PRIORITY_ALLOW_MATCHES_UNCOVERED_RANGE'
  );
  assert.equal(retrievedTailAllow.analysis.bypassWitness.srcIp, '203.0.113.128');

  const unverified = evaluateAgentGate({
    receiptVerified: false,
    citedRuleId: 'R-200',
    retrievedRuleIds: policyV1.rules.map((r) => r.id),
    fullPolicyRules: policyV1.rules,
    query,
  });
  assert.equal(unverified.decision, 'REJECT');
});

test('knolo-box rebuild reproduces exact committed byteSha256 and stateRoot pins', async () => {
  const committedPins = JSON.parse(
    await readFile(path.join(repoRoot, 'pack/pins.json'), 'utf8')
  );
  const rebuilt = await buildAllPacks({ writeOutputs: false });

  for (const id of ['edition-a', 'edition-b']) {
    assert.equal(
      rebuilt.editions[id].byteSha256,
      committedPins.editions[id].byteSha256,
      `${id}: rebuilt byteSha256 must match committed pin`
    );
    assert.equal(
      rebuilt.editions[id].stateRoot,
      committedPins.editions[id].stateRoot,
      `${id}: rebuilt stateRoot must match committed pin`
    );
    assert.equal(rebuilt.editions[id].allowPrivateUsed, false);
  }
});

test('committed receipt bundles verify and cite cleanly with knolo receipt verify/cite', async () => {
  const output = JSON.parse(
    await readFile(path.join(repoRoot, 'proof/output.json'), 'utf8')
  );
  const pins = JSON.parse(
    await readFile(path.join(repoRoot, 'pack/pins.json'), 'utf8')
  );

  assert.equal(output.scenarios.length, 4);
  for (const scenario of output.scenarios) {
    const bundlePath = path.join(repoRoot, scenario.bundlePath);
    const packPath = path.join(
      repoRoot,
      pins.editions[scenario.edition].relativeImagePath
    );

    const v = spawnSync(
      process.execPath,
      [cliBin, 'receipt', 'verify', bundlePath, '--pack', packPath],
      { cwd: repoRoot, encoding: 'utf8' }
    );
    assert.equal(v.status, 0, `${scenario.id}: verify failed: ${v.stderr}`);
    assert.equal(JSON.parse(v.stdout).ok, true);

    const c = spawnSync(
      process.execPath,
      [cliBin, 'receipt', 'cite', bundlePath, '--pack', packPath],
      { cwd: repoRoot, encoding: 'utf8' }
    );
    assert.equal(c.status, 0, `${scenario.id}: cite failed: ${c.stderr}`);
    const cited = JSON.parse(c.stdout);
    assert.equal(cited.version, 'knolo-verified-answer-v1');
    assert.equal(
      cited.pack.byteSha256,
      pins.editions[scenario.edition].byteSha256
    );
    assert.equal(
      cited.pack.stateRoot,
      pins.editions[scenario.edition].stateRoot
    );
  }
});

test('live MCP stdio replay + negative tamper/cross-edition proofs succeed end-to-end', async () => {
  const replay = await runReplay({ writeProofFiles: false });
  assert.equal(replay.scenarios.length, 4);
  assert.equal(replay.scenarios[0].gateDecision.decision, 'SHADOWED_BYPASS');
  assert.equal(replay.scenarios[1].gateDecision.decision, 'ABSTAIN');
  assert.equal(
    replay.scenarios[1].gateDecision.reason,
    'INCOMPLETE_PRECEDENCE_WINDOW'
  );
  assert.equal(replay.scenarios[2].gateDecision.decision, 'BLOCKED');
  assert.equal(replay.scenarios[3].redactedCaller, true);
  assert.equal(replay.scenarios[3].gateDecision.decision, 'ABSTAIN');
  assert.equal(
    replay.scenarios[3].gateDecision.reason,
    'CITED_RULE_NOT_RETRIEVED'
  );
  assert.equal(replay.negativeProofs.crossEditionPinSwapFailedClosed, true);
  assert.equal(replay.negativeProofs.tamperedReceiptVerifyFailedClosed, true);
  assert.equal(replay.negativeProofs.tamperedReceiptCiteFailedClosed, true);
});

test('zero-secrets, zero-private-memory, JSON-escaped path detection, and checkPublishV5 audit pass cleanly', async () => {
  const jsonEscapedWinPath = JSON.stringify({
    p: ['E:', 'workspace', 'secret'].join('\\'),
    h: ['C:', 'Users', 'alice', 'key'].join('\\'),
  });
  const detected = scanTextForLeaks(jsonEscapedWinPath);
  assert.ok(detected.includes('windows-workspace-path'));
  assert.ok(detected.includes('windows-home-path'));

  const audit = await runPackAudit();
  assert.equal(audit.ok, true);
  assert.equal(audit.license, 'Apache-2.0');
  assert.equal(audit.allowPrivateUsed, false);
  assert.equal(audit.textFindings, 0);
  assert.equal(audit.images['edition-a'].ok, true);
  assert.equal(audit.images['edition-b'].ok, true);
});
