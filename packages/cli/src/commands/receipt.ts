import { createHash, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CommitReceiptPayloadSchema, CycloneDxAiBomSchema, FullCommitSchema, SignedCommitReceiptSchema, toCycloneDxBom,
  type AiTrustManifest, type CommitReceiptPayload,
} from '@crxo/schema';
import { runDeterministicAudit } from '../scanner';
import { CLI_VERSION } from '../scanner/bom';
import { hasCleanCommit } from '../scanner/git-source';

const lifetime = 30 * 24 * 60 * 60 * 1000;
const issuer = 'CRXO local first-party rehearsal';
const json = (value: unknown) => JSON.stringify(value, (_key, v: unknown) => {
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    return Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  }
  return v;
}) + '\n';
const digest = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const fingerprint = (key: KeyObject) => digest(key.export({ type: 'spki', format: 'der' }));

function controls(manifest: AiTrustManifest): CommitReceiptPayload['controls'] {
  return manifest.crxo.findings.map(f => {
    const declared = f.passed && f.evidenceFiles.some(p => p.startsWith('crxo.config.json'));
    return {
      rule: f.ruleId, citations: f.evidenceFiles,
      source: declared ? 'founder_attested' : 'repo_verified',
      status: !f.passed ? 'needs_review' : declared ? 'declared' : f.evidenceFiles.length ? 'observed' : 'no_match',
    };
  });
}

interface IssueOptions { cwd: string; commit: string; repository: string; organization: string; receiptId: string; out: string }

// The issuer always performs its own offline scan. A submitted BOM cannot be signed.
export function issueReceipt(options: IssueOptions) {
  const commit = FullCommitSchema.parse(options.commit);
  if (!hasCleanCommit(options.cwd)) throw new Error('Issuance requires a clean repository or a read-only bare snapshot.');
  const { manifest } = runDeterministicAudit({ cwd: options.cwd, commit });
  const { crxo } = manifest;
  if (!crxo.repoIdentifier || crxo.repoIdentifier !== options.repository || crxo.commitSha !== commit ||
      crxo.provenance?.source !== 'git-commit') throw new Error('Repository or commit does not match the local issuance scope.');
  const bom = json(toCycloneDxBom(manifest));
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const keyId = fingerprint(publicKey);
  const payload = CommitReceiptPayloadSchema.parse({
    version: 1, receiptId: options.receiptId, issuer, keyId, organization: options.organization,
    repository: crxo.repoIdentifier, commit, tree: crxo.provenance.tree, bomSha256: digest(bom),
    scannerVersion: CLI_VERSION, scannerSha256: digest(fs.readFileSync(fileURLToPath(import.meta.url))),
    procedures: ['Scan regular Git blobs at the pinned tree using the CRXO-001 through CRXO-020 static rules.',
      'Record repository observations and vendor policy declarations separately. Provider contracts and runtime behavior require independent evidence.'],
    controls: controls(manifest),
    exceptions: crxo.findings.filter(f => !f.passed).map(f => ({ rule: f.ruleId, severity: f.severity, summary: f.summary })),
    issuedAt: crxo.scannedAt, expiresAt: new Date(Date.parse(crxo.scannedAt) + lifetime).toISOString(),
  });
  const signature = sign(null, Buffer.from(json(payload)), privateKey).toString('base64');
  const out = path.resolve(options.out);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  if (fs.existsSync(out)) throw new Error('The receipt output directory already exists.');
  const staging = fs.mkdtempSync(out + '.issuing-');
  try {
    fs.writeFileSync(path.join(staging, 'ai-trust.json'), bom);
    fs.writeFileSync(path.join(staging, 'issuer-public.pem'), publicKey.export({ format: 'pem', type: 'spki' }));
    fs.writeFileSync(path.join(staging, 'receipt.json'), JSON.stringify({ payload, signature }, null, 2) + '\n');
    fs.renameSync(staging, out);
  } finally {
    // Only these fixed output files can have been created in our private staging directory.
    if (fs.existsSync(staging)) {
      for (const name of ['ai-trust.json', 'issuer-public.pem', 'receipt.json']) fs.rmSync(path.join(staging, name), { force: true });
      fs.rmdirSync(staging);
    }
  }
  return payload;
}

interface VerifyOptions {
  dir: string; keyId: string; repository: string; commit: string; now?: Date; revoked?: string[];
}

export function verifyReceipt(options: VerifyOptions) {
  FullCommitSchema.parse(options.commit);
  const read = (name: string) => fs.readFileSync(path.join(options.dir, name));
  const { payload, signature } = SignedCommitReceiptSchema.parse(JSON.parse(read('receipt.json').toString('utf8')));
  const publicKey = createPublicKey(read('issuer-public.pem'));
  const bytes = Buffer.from(signature, 'base64');
  if (publicKey.asymmetricKeyType !== 'ed25519' || fingerprint(publicKey) !== options.keyId ||
      payload.keyId !== options.keyId || payload.repository !== options.repository ||
      bytes.toString('base64') !== signature || !verify(null, Buffer.from(json(payload)), publicKey, bytes)) {
    throw new Error('Receipt signature, pinned key or expected repository does not match.');
  }
  const bom = read('ai-trust.json');
  if (digest(bom) !== payload.bomSha256) throw new Error('BOM digest mismatch.');
  const manifest = CycloneDxAiBomSchema.parse(JSON.parse(bom.toString('utf8')));
  if (json(toCycloneDxBom(manifest)) !== bom.toString('utf8') ||
      manifest.crxo.commitSha !== payload.commit || manifest.crxo.repoIdentifier !== payload.repository ||
      manifest.crxo.provenance?.source !== 'git-commit' || manifest.crxo.provenance.tree !== payload.tree) {
    throw new Error('BOM provenance mismatch.');
  }
  const now = (options.now ?? new Date()).getTime();
  const issued = Date.parse(payload.issuedAt);
  const expires = Date.parse(payload.expiresAt);
  if (expires <= issued || expires > issued + lifetime || now < issued) throw new Error('Invalid receipt validity period.');
  const status = options.revoked?.includes(payload.receiptId) ? 'revoked'
    : now >= expires ? 'expired' : options.commit !== payload.commit ? 'superseded' : 'current';
  return { receiptId: payload.receiptId, status, commit: payload.commit, tree: payload.tree, bomSha256: payload.bomSha256,
    keyId: payload.keyId, checks: payload.controls.length, exceptions: payload.exceptions.length, expiresAt: payload.expiresAt };
}
