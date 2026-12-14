// Builds Edition A (policy-v1) and Edition B (policy-v2) V5 Knowledge Images
// using @knolo/box (`build`, `verify --strict`, `export --license Apache-2.0`),
// never passing --allow-private or --allow-findings.
// Apache-2.0.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const boxBin = path.join(repoRoot, 'node_modules/@knolo/box/bin/knolo-box.mjs');

function runBox(args, env) {
  const res = spawnSync(process.execPath, [boxBin, ...args], {
    cwd: repoRoot,
    env,
    encoding: 'utf8',
  });
  if (res.status !== 0) {
    throw new Error(
      `knolo-box ${args.join(' ')} failed (exit ${res.status}):\n${res.stderr}\n${res.stdout}`
    );
  }
  return JSON.parse(res.stdout);
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export async function buildEdition({
  editionId,
  label,
  policyRelDir,
  destDir,
}) {
  const tmpRoot = await mkdtemp(
    path.join(os.tmpdir(), `knolo-acl-build-${editionId}-`)
  );
  try {
    const emptyGrokHome = path.join(tmpRoot, 'empty-grok-home');
    const buildOut = path.join(tmpRoot, 'box-out');
    const exportOut = path.join(tmpRoot, 'export-out');
    await mkdir(emptyGrokHome, { recursive: true });
    await mkdir(buildOut, { recursive: true });

    const boxConfigPath = path.join(tmpRoot, 'box.config.json');
    const boxConfig = {
      output: buildOut,
      grokHome: emptyGrokHome,
      agents: ['acl-auditor'],
      agentId: 'acl-auditor',
      scopes: {
        files: {
          roots: [
            path.join(repoRoot, 'knowledge/shared'),
            path.join(repoRoot, policyRelDir),
          ],
        },
        skills: { roots: [] },
        memory: { roots: [] },
        transcripts: { roots: [] },
      },
    };
    await writeFile(boxConfigPath, `${JSON.stringify(boxConfig, null, 2)}\n`);

    const env = { ...process.env, GROK_HOME: emptyGrokHome };

    // 1. Build with knolo-box (files scope only; zero memory/transcripts).
    const buildStatus = runBox(['build', '--config', boxConfigPath], env);
    assert.ok(Array.isArray(buildStatus), `${editionId}: expected status array`);
    const builtIds = buildStatus.map((s) => s.id);
    assert.deepEqual(
      builtIds,
      ['files'],
      `${editionId}: only files scope may be built (got ${builtIds.join(',')})`
    );
    assert.equal(buildStatus[0].pinMatches, true);
    assert.equal(buildStatus[0].stale, false);

    const boxPins = JSON.parse(
      await readFile(path.join(buildOut, 'pins.json'), 'utf8')
    );
    const pin = boxPins.scopes?.files;
    assert.ok(pin, `${editionId}: missing files pin in pins.json`);
    assert.equal(boxPins.scopes?.memory, undefined, 'memory must stay out');
    assert.equal(
      boxPins.scopes?.transcripts,
      undefined,
      'transcripts must stay out'
    );

    // 2. Strict pin & freshness verification.
    const verifyReport = runBox(
      ['verify', '--config', boxConfigPath, '--strict'],
      env
    );
    assert.equal(verifyReport.ok, true, `${editionId}: strict verify failed`);

    // 3. Export under Apache-2.0 (NEVER --allow-private, NEVER --allow-findings).
    const exportReport = runBox(
      [
        'export',
        '--config',
        boxConfigPath,
        '--out',
        exportOut,
        '--license',
        'Apache-2.0',
      ],
      env
    );
    assert.equal(exportReport.ok, true, `${editionId}: export failed`);

    const exportedImagePath = path.join(exportOut, 'files.v5');
    const exportedPolicyPath = path.join(buildOut, 'policy.json');
    const imageBytes = await readFile(exportedImagePath);
    const computedSha = sha256Hex(imageBytes);
    assert.equal(
      computedSha,
      pin.sha256,
      `${editionId}: exported image sha256 mismatch`
    );

    if (destDir) {
      await rm(destDir, { recursive: true, force: true });
      await mkdir(destDir, { recursive: true });
      await copyFile(exportedImagePath, path.join(destDir, 'files.v5'));
      await copyFile(exportedPolicyPath, path.join(destDir, 'policy.json'));
    }

    return {
      editionId,
      label,
      license: 'Apache-2.0',
      scope: 'files',
      relativeImagePath: `pack/exported/${editionId}/files.v5`,
      relativePolicyPath: `pack/exported/${editionId}/policy.json`,
      byteLength: imageBytes.length,
      byteSha256: pin.sha256,
      stateRoot: pin.stateRoot,
      sourceDigest: pin.sourceDigest,
      privateExcluded: true,
      allowPrivateUsed: false,
      allowFindingsUsed: false,
      strictVerifyOk: verifyReport.ok,
      exportOk: exportReport.ok,
    };
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
}

export async function buildAllPacks({ writeOutputs = true } = {}) {
  const editionA = await buildEdition({
    editionId: 'edition-a',
    label: 'Edge ACL Policy v1 (Flawed Order: R-100 ALLOW shadows R-200 DENY)',
    policyRelDir: 'knowledge/edition-a/policy',
    destDir: writeOutputs
      ? path.join(repoRoot, 'pack/exported/edition-a')
      : null,
  });
  const editionB = await buildEdition({
    editionId: 'edition-b',
    label: 'Edge ACL Policy v2 (Remediated Order: R-090 DENY hoisted above R-100)',
    policyRelDir: 'knowledge/edition-b/policy',
    destDir: writeOutputs
      ? path.join(repoRoot, 'pack/exported/edition-b')
      : null,
  });

  assert.notEqual(
    editionA.byteSha256,
    editionB.byteSha256,
    'Edition A and Edition B must have distinct byteSha256 pins'
  );
  assert.notEqual(
    editionA.stateRoot,
    editionB.stateRoot,
    'Edition A and Edition B must have distinct stateRoot pins'
  );

  const summary = {
    version: 1,
    packName: 'knolo-acl-shadow-replay',
    license: 'Apache-2.0',
    allowPrivateUsed: false,
    editions: {
      'edition-a': editionA,
      'edition-b': editionB,
    },
  };

  if (writeOutputs) {
    await writeFile(
      path.join(repoRoot, 'pack/pins.json'),
      `${JSON.stringify(summary, null, 2)}\n`
    );
  }
  return summary;
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const result = await buildAllPacks({ writeOutputs: true });
  console.log(JSON.stringify(result, null, 2));
}
