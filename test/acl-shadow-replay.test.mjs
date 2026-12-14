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
import { runPackAudit } from '../scripts/audit-pack.mjs';
import { runReplay } from '../scripts/replay.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const cliBin = path.join(repoRoot, 'node_modules/@knolo/cli/bin/knolo.mjs');

test('CIDR parser handles /0, /24, /26, /32 boundaries and rejects malformed inputs', () => {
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

  assert.throws(() => parseCidr('203.0.113.0/33'));
  assert.throws(() => parseCidr('999.0.0.1/24'));
  assert.throws(() => parseIpv4('not-an-ip'));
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

  // Exhaustively evaluate every single IP in 203.0.113.0/24 (256 packets)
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

  // Authorized bastion remains reachable on both editions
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

test('policy gate returns ABSTAIN on partial retrieval even when receipt verifies', async () => {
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
  assert.equal(replay.scenarios[2].gateDecision.decision, 'BLOCKED');
  assert.equal(replay.scenarios[3].redactedCaller, true);
  assert.equal(replay.negativeProofs.crossEditionPinSwapFailedClosed, true);
  assert.equal(replay.negativeProofs.tamperedReceiptVerifyFailedClosed, true);
  assert.equal(replay.negativeProofs.tamperedReceiptCiteFailedClosed, true);
});

test('zero-secrets, zero-private-memory, and checkPublishV5 audit passes cleanly', async () => {
  const audit = await runPackAudit();
  assert.equal(audit.ok, true);
  assert.equal(audit.license, 'Apache-2.0');
  assert.equal(audit.allowPrivateUsed, false);
  assert.equal(audit.textFindings, 0);
  assert.equal(audit.images['edition-a'].ok, true);
  assert.equal(audit.images['edition-b'].ok, true);
});
