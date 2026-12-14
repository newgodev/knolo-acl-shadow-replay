// Zero-secrets, zero-private-memory, zero-home-path, and Apache-2.0 publish
// safety audit for knolo-acl-shadow-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkKnowledgePublishV5, mountKnowledgeImageV5 } from '@knolo/core';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');

const SECRET_PATTERNS = [
  { name: 'private-key-header', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  {
    name: 'github-pat',
    re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  { name: 'openai-key', re: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { name: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  {
    name: 'windows-home-path',
    re: /[A-Za-z]:(?:\\{1,2}|\/)Users(?:\\{1,2}|\/)[^\\/\s"']+/i,
  },
  {
    name: 'windows-workspace-path',
    re: /[A-Za-z]:(?:\\{1,2}|\/)workspace(?:\\{1,2}|\/)/i,
  },
  { name: 'unix-home-path', re: /\/(?:Users|home)\/[A-Za-z0-9._-]+\// },
];

export function scanTextForLeaks(text) {
  const hits = [];
  for (const pat of SECRET_PATTERNS) {
    if (pat.re.test(text)) {
      hits.push(pat.name);
    }
  }
  return hits;
}

async function walkFiles(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (
      entry.name === '.git' ||
      entry.name === 'node_modules' ||
      entry.name === '.knolo-tmp'
    ) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await walkFiles(full)));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export async function runPackAudit() {
  const files = await walkFiles(repoRoot);
  const textFindings = [];

  for (const file of files) {
    const rel = path.relative(repoRoot, file).split(path.sep).join('/');
    if (rel.endsWith('.v5') || rel === 'package-lock.json') continue;
    const text = await readFile(file, 'utf8');
    if (rel !== 'scripts/audit-pack.mjs') {
      for (const rule of scanTextForLeaks(text)) {
        textFindings.push({ file: rel, rule });
      }
    }
    if (
      rel === 'scripts/build-packs.mjs' &&
      /['"]--allow-private['"]/.test(text)
    ) {
      textFindings.push({ file: rel, rule: 'allow-private-flag-forbidden' });
    }
  }
  assert.deepEqual(
    textFindings,
    [],
    `Secret/path audit findings: ${JSON.stringify(textFindings)}`
  );

  // Check Apache-2.0 LICENSE file exists and matches Apache-2.0 header.
  const licenseText = await readFile(path.join(repoRoot, 'LICENSE'), 'utf8');
  assert.match(licenseText, /Apache License/);
  assert.match(licenseText, /Version 2\.0, January 2004/);

  // Run @knolo/core checkPublishV5 on BOTH exported V5 images!
  const pins = JSON.parse(
    await readFile(path.join(repoRoot, 'pack/pins.json'), 'utf8')
  );
  const imageReports = {};
  for (const [editionId, meta] of Object.entries(pins.editions)) {
    const imgPath = path.join(repoRoot, meta.relativeImagePath);
    const bytes = await readFile(imgPath);
    const s = await stat(imgPath);
    assert.ok(s.size > 0, `${editionId}: empty image`);

    // Check mounted scopes/objects contain zero memory or transcripts chunks.
    const mounted = mountKnowledgeImageV5(bytes);
    assert.equal(
      mounted.stateRoot,
      meta.stateRoot,
      `${editionId}: stateRoot pin mismatch`
    );

    const publishReport = checkKnowledgePublishV5(bytes, {
      license: 'Apache-2.0',
      allowPrivate: false,
    });
    assert.equal(
      publishReport.ok,
      true,
      `${editionId}: checkKnowledgePublishV5 failed: ${JSON.stringify(publishReport)}`
    );
    assert.equal(
      publishReport.findings.length,
      0,
      `${editionId}: non-zero publish findings: ${JSON.stringify(publishReport.findings)}`
    );
    assert.deepEqual(
      publishReport.scopes,
      ['files'],
      `${editionId}: only files scope may be packed`
    );
    assert.deepEqual(
      publishReport.overrides,
      [],
      `${editionId}: no publish overrides allowed`
    );
    for (const obj of mounted.objects) {
      assert.notEqual(obj.meta?.scope, 'memory', 'memory chunk forbidden');
      assert.notEqual(
        obj.meta?.scope,
        'transcripts',
        'transcripts chunk forbidden'
      );
    }
    imageReports[editionId] = {
      ok: publishReport.ok,
      verified: publishReport.verified,
      chunks: publishReport.chunks,
      scopes: publishReport.scopes,
      overrides: publishReport.overrides,
      findingsCount: publishReport.findings.length,
      stateRoot: mounted.stateRoot,
      byteLength: bytes.length,
    };
  }

  return {
    ok: true,
    license: 'Apache-2.0',
    allowPrivateUsed: false,
    filesScanned: files.length,
    textFindings: 0,
    images: imageReports,
  };
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const report = await runPackAudit();
  console.log(JSON.stringify(report, null, 2));
}
