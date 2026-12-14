// End-to-end offline MCP stdio query + portable receipt export/verify/cite
// replay for knolo-acl-shadow-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeSourceBlockAccess,
  evaluateAgentGate,
  evaluatePacket,
} from '../src/acl-solver.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const mcpBin = path.join(repoRoot, 'node_modules/@knolo/mcp/bin/knolo-mcp.mjs');
const cliBin = path.join(repoRoot, 'node_modules/@knolo/cli/bin/knolo.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [cliBin, ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
}

async function startMcpSession(configPath) {
  const child = spawn(process.execPath, [mcpBin, '--config', configPath], {
    cwd: repoRoot,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stdoutBuf = '';
  let stderrBuf = '';
  const messages = [];
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    stdoutBuf += chunk;
    const lines = stdoutBuf.split('\n');
    stdoutBuf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith('{')) messages.push(JSON.parse(trimmed));
    }
  });
  child.stderr.on('data', (chunk) => {
    stderrBuf += chunk;
  });

  let nextId = 1;
  const send = (payload) => child.stdin.write(`${JSON.stringify(payload)}\n`);
  const waitForId = (id, timeoutMs = 20000) =>
    new Promise((resolve, reject) => {
      const start = Date.now();
      const timer = setInterval(() => {
        const found = messages.find((m) => m.id === id);
        if (found) {
          clearInterval(timer);
          resolve(found);
          return;
        }
        if (Date.now() - start > timeoutMs) {
          clearInterval(timer);
          reject(new Error(`Timeout waiting for id=${id}. stderr=${stderrBuf}`));
        }
      }, 20);
    });

  const request = async (method, params) => {
    const id = nextId++;
    send({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
    const resp = await waitForId(id);
    if (resp.error) {
      throw new Error(`JSON-RPC error on ${method}: ${JSON.stringify(resp.error)}`);
    }
    return resp.result;
  };

  const init = await request('initialize', {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'knolo-acl-shadow-replay', version: '1.0.0' },
  });
  assert.equal(init?.serverInfo?.name, 'knolo');
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });

  const listed = await request('tools/list');
  const tools = (listed?.tools ?? []).map((t) => t.name).sort();

  return {
    tools,
    callTool: async (name, args) => {
      const res = await request('tools/call', { name, arguments: args });
      if (res?.isError) {
        const msg = (res.content ?? []).map((c) => c.text ?? '').join('\n');
        throw new Error(`MCP tool ${name} failed: ${msg}`);
      }
      return (res.content ?? []).map((c) => c.text ?? '').join('\n');
    },
    close: () => {
      child.stdin.end();
      child.kill();
    },
  };
}

export async function runReplay({ writeProofFiles = true } = {}) {
  const pins = JSON.parse(
    await readFile(path.join(repoRoot, 'pack/pins.json'), 'utf8')
  );
  const policyV1 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v1.json'), 'utf8')
  );
  const policyV2 = JSON.parse(
    await readFile(path.join(repoRoot, 'fixtures/edge-acl-v2.json'), 'utf8')
  );

  const edA = pins.editions['edition-a'];
  const edB = pins.editions['edition-b'];
  const imgAPath = path.join(repoRoot, edA.relativeImagePath);
  const imgBPath = path.join(repoRoot, edB.relativeImagePath);
  const polAPath = path.join(repoRoot, edA.relativePolicyPath);
  const polBPath = path.join(repoRoot, edB.relativePolicyPath);

  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'knolo-acl-replay-'));
  try {
    const auditDir = path.join(tmpRoot, 'audit');
    await mkdir(auditDir, { recursive: true });
    const mcpConfigPath = path.join(tmpRoot, 'knolo-mcp.json');
    const mcpConfig = {
      agentId: 'acl-auditor',
      auditDir,
      mounts: [
        {
          id: 'acl-edition-a',
          path: imgAPath,
          sha256: edA.byteSha256,
          stateRoot: edA.stateRoot,
          policyPath: polAPath,
          agents: ['acl-auditor'],
          principal: 'box:reader',
        },
        {
          id: 'acl-edition-b',
          path: imgBPath,
          sha256: edB.byteSha256,
          stateRoot: edB.stateRoot,
          policyPath: polBPath,
          agents: ['acl-auditor'],
          principal: 'box:reader',
        },
      ],
    };
    await writeFile(mcpConfigPath, `${JSON.stringify(mcpConfig, null, 2)}\n`);

    const session = await startMcpSession(mcpConfigPath);
    const scenarios = [];
    const bundleDir = path.join(tmpRoot, 'bundles');
    await mkdir(bundleDir, { recursive: true });

    const querySpec = {
      protocol: 'tcp',
      srcCidr: '203.0.113.0/24',
      dstIp: '10.20.0.10',
      dstPort: 5432,
    };

    try {
      await session.callTool('knolo_status', {});
      await session.callTool('knolo_verify', { imageId: 'acl-edition-a' });
      await session.callTool('knolo_verify', { imageId: 'acl-edition-b' });

      const runs = [
        {
          id: '01-edition-a-shadowed-deny',
          title:
            'Edition A (policy-v1): R-200 DENY exists and verifies, yet R-100 ALLOW shadows 64/256 IPs',
          imageId: 'acl-edition-a',
          packPath: imgAPath,
          edition: 'edition-a',
          query: 'R-200 block external database 5432',
          limit: 3,
          redact: false,
          expectedReadbackNeedle: 'R-200',
          citedRuleId: 'R-200',
          retrievedRuleIds: policyV1.rules.map((r) => r.id),
          policyRules: policyV1.rules,
        },
        {
          id: '02-edition-a-partial-retrieval-abstain',
          title:
            'Edition A (policy-v1): Valid receipt with partial precedence visibility forces ABSTAIN',
          imageId: 'acl-edition-a',
          packPath: imgAPath,
          edition: 'edition-a',
          query: 'R-200 DENY 203.0.113.0/24 5432',
          limit: 1,
          redact: true,
          expectedReadbackNeedle: 'R-200',
          citedRuleId: 'R-200',
          // Agent only inspected R-200 without verifying higher-priority rules R-050..R-150
          retrievedRuleIds: ['R-200'],
          policyRules: policyV1.rules,
        },
        {
          id: '03-edition-b-hoisted-deny-blocked',
          title:
            'Edition B (policy-v2): Hoisted R-090 DENY blocks all 256/256 untrusted IPs while preserving bastion R-050',
          imageId: 'acl-edition-b',
          packPath: imgBPath,
          edition: 'edition-b',
          query: 'R-090 hoisted explicit deny 5432',
          limit: 3,
          redact: false,
          expectedReadbackNeedle: 'R-090',
          citedRuleId: 'R-090',
          retrievedRuleIds: policyV2.rules.map((r) => r.id),
          policyRules: policyV2.rules,
        },
        {
          id: '04-shared-invariant-receipt-vs-proof',
          title:
            'Shared runbook: Valid caller-redacted runbook receipt without retrieved ACL rules forces ABSTAIN (CITED_RULE_NOT_RETRIEVED)',
          imageId: 'acl-edition-b',
          packPath: imgBPath,
          edition: 'edition-b',
          query: 'INCOMPLETE_PRECEDENCE_WINDOW abstention rule',
          limit: 2,
          redact: true,
          expectedReadbackNeedle: 'INCOMPLETE_PRECEDENCE_WINDOW',
          citedRuleId: 'R-090',
          // Runbook query retrieved guidance text, not the ACL rule table itself
          retrievedRuleIds: [],
          policyRules: policyV2.rules,
        },
      ];

      for (const item of runs) {
        const searchText = await session.callTool('knolo_search', {
          imageIds: [item.imageId],
          query: item.query,
          limit: item.limit,
        });
        const match = searchText.match(/qr_[a-f0-9]{24}/);
        assert.ok(match, `${item.id}: missing qr_ receipt in search response`);
        const receiptId = match[0];

        const rawReceipt = JSON.parse(
          await readFile(path.join(auditDir, `${receiptId}.json`), 'utf8')
        );
        assert.equal(
          rawReceipt.imageId,
          item.imageId,
          `${item.id}: receipt imageId mismatch`
        );
        const topHit = rawReceipt.queryResult.hits[0];
        assert.ok(topHit?.objectId, `${item.id}: no hit objectId`);

        // Confirm knolo_get reads back the cited object against the pinned stateRoot.
        const getText = await session.callTool('knolo_get', {
          imageId: item.imageId,
          objectId: topHit.objectId,
          stateRoot: rawReceipt.stateRoot,
        });
        assert.ok(getText.length > 0, `${item.id}: knolo_get returned empty text`);
        assert.ok(
          getText.includes(item.expectedReadbackNeedle),
          `${item.id}: knolo_get text missing expected evidence token ${item.expectedReadbackNeedle}`
        );

        const bundleFile = `${item.id}.receipt.json`;
        const bundlePath = path.join(bundleDir, bundleFile);
        const exportArgs = [
          'receipt',
          'export',
          receiptId,
          '--config',
          mcpConfigPath,
          '--out',
          bundlePath,
        ];
        if (item.redact) exportArgs.push('--redact');
        const exportRes = runCli(exportArgs);
        assert.equal(
          exportRes.status,
          0,
          `${item.id}: knolo receipt export failed: ${exportRes.stderr}`
        );

        const verifyRes = runCli([
          'receipt',
          'verify',
          bundlePath,
          '--pack',
          item.packPath,
        ]);
        assert.equal(
          verifyRes.status,
          0,
          `${item.id}: knolo receipt verify failed: ${verifyRes.stderr}`
        );
        const verifyOutput = JSON.parse(verifyRes.stdout);
        assert.equal(verifyOutput.ok, true, `${item.id}: verify ok !== true`);

        const citeRes = runCli([
          'receipt',
          'cite',
          bundlePath,
          '--pack',
          item.packPath,
        ]);
        assert.equal(
          citeRes.status,
          0,
          `${item.id}: knolo receipt cite failed: ${citeRes.stderr}`
        );
        const citeOutput = JSON.parse(citeRes.stdout);
        assert.equal(citeOutput.version, 'knolo-verified-answer-v1');

        const gateDecision = evaluateAgentGate({
          receiptVerified: verifyOutput.ok === true,
          citedRuleId: item.citedRuleId,
          retrievedRuleIds: item.retrievedRuleIds,
          fullPolicyRules: item.policyRules,
          query: querySpec,
        });

        scenarios.push({
          id: item.id,
          title: item.title,
          edition: item.edition,
          query: item.query,
          limit: item.limit,
          redactedCaller: item.redact,
          receiptId,
          citedObjectId: topHit.objectId,
          bundlePath: `proof/bundles/${bundleFile}`,
          verify: verifyOutput,
          cite: citeOutput,
          gateDecision,
        });
      }
    } finally {
      session.close();
    }

    // Negative Proof 1: Cross-edition pin swap (Edition A bundle verified against Edition B image)
    const edABundlePath = path.join(
      bundleDir,
      '01-edition-a-shadowed-deny.receipt.json'
    );
    const crossVerify = runCli([
      'receipt',
      'verify',
      edABundlePath,
      '--pack',
      imgBPath,
    ]);
    assert.notEqual(
      crossVerify.status,
      0,
      'Cross-edition pin verification must fail closed'
    );

    // Negative Proof 2: Tampered receipt span fails both verify and cite closed
    const tamperedBundle = JSON.parse(await readFile(edABundlePath, 'utf8'));
    tamperedBundle.receipt.returned[0].end += 1;
    const tamperedPath = path.join(tmpRoot, 'tampered.receipt.json');
    await writeFile(
      tamperedPath,
      `${JSON.stringify(tamperedBundle, null, 2)}\n`
    );
    const tamperVerify = runCli([
      'receipt',
      'verify',
      tamperedPath,
      '--pack',
      imgAPath,
    ]);
    assert.notEqual(
      tamperVerify.status,
      0,
      'Tampered receipt verify must fail closed'
    );
    const tamperCite = runCli([
      'receipt',
      'cite',
      tamperedPath,
      '--pack',
      imgAPath,
    ]);
    assert.notEqual(
      tamperCite.status,
      0,
      'Tampered receipt cite must fail closed'
    );

    // Concrete canary packet checks across Edition A vs Edition B
    const canaries = {
      untrustedBypassCandidate: {
        packet: {
          protocol: 'tcp',
          srcIp: '203.0.113.64',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        },
        editionA: evaluatePacket(policyV1.rules, {
          protocol: 'tcp',
          srcIp: '203.0.113.64',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
        editionB: evaluatePacket(policyV2.rules, {
          protocol: 'tcp',
          srcIp: '203.0.113.64',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
      },
      authorizedBastion: {
        packet: {
          protocol: 'tcp',
          srcIp: '10.99.0.5',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        },
        editionA: evaluatePacket(policyV1.rules, {
          protocol: 'tcp',
          srcIp: '10.99.0.5',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
        editionB: evaluatePacket(policyV2.rules, {
          protocol: 'tcp',
          srcIp: '10.99.0.5',
          dstIp: '10.20.0.10',
          dstPort: 5432,
        }),
      },
    };

    const output = {
      packName: 'knolo-acl-shadow-replay',
      license: 'Apache-2.0',
      note: 'A receipt is an integrity check. It does not mean a claim is proven.',
      mcpTools: session.tools,
      pins: {
        'edition-a': {
          byteSha256: edA.byteSha256,
          stateRoot: edA.stateRoot,
        },
        'edition-b': {
          byteSha256: edB.byteSha256,
          stateRoot: edB.stateRoot,
        },
      },
      solverSummary: {
        editionA: analyzeSourceBlockAccess(policyV1.rules, querySpec),
        editionB: analyzeSourceBlockAccess(policyV2.rules, querySpec),
      },
      canaries,
      scenarios,
      negativeProofs: {
        crossEditionPinSwapFailedClosed: crossVerify.status !== 0,
        tamperedReceiptVerifyFailedClosed: tamperVerify.status !== 0,
        tamperedReceiptCiteFailedClosed: tamperCite.status !== 0,
      },
    };

    if (writeProofFiles) {
      const destBundles = path.join(repoRoot, 'proof/bundles');
      await rm(destBundles, { recursive: true, force: true });
      await mkdir(destBundles, { recursive: true });
      for (const file of await readdir(bundleDir)) {
        await copyFile(path.join(bundleDir, file), path.join(destBundles, file));
      }
      await writeFile(
        path.join(repoRoot, 'proof/output.json'),
        `${JSON.stringify(output, null, 2)}\n`
      );
    }

    return output;
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const result = await runReplay({ writeProofFiles: true });
  console.log(JSON.stringify(result, null, 2));
}
