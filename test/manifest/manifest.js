import { use as chaiUse, expect } from 'chai';
import chaiAsPromised from 'chai-as-promised'; // eslint-disable-line import-x/newline-after-import
chaiUse(chaiAsPromised);

import { mkdtempSync, mkdirSync, chmodSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { Readable } from 'node:stream';
import { spawnSync, fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as openpgp from 'openpgp';
import * as webStream from '@openpgp/web-stream-tools';
import {
  signManifest,
  signManifestBatch,
  verifyManifest,
  isManifestSignatureValid,
  createKeyring,
  collectBytes,
  LEGACY_SIGNING_CONFIG,
  describeSignatureVersion
} from '../../manifest/index.js';

const encoder = new TextEncoder();
const MODULE_DIR = dirname(fileURLToPath(import.meta.url));

function concatBytes(chunks) {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }
  return merged;
}

// Mirrors the incident report: 23 lines, each with three trailing spaces and
// CRLF endings. Every byte (412 lines in production) must survive the round trip.
const LINES = 23;
const buildCanonicalManifest = () => {
  const line = 'artifact;sha256;size;owner   ';
  return concatBytes(Array.from({ length: LINES }, () => encoder.encode(`${line}\r\n`)));
};

export default () => describe('Manifest signing service', function() {
  this.timeout(180000); // eslint-disable-line no-invalid-this

  let signingKey;
  let publicKey;
  let manifest;

  before(async () => {
    const generated = await openpgp.generateKey({
      type: 'rsa',
      rsaBits: 3072,
      userIDs: [{ name: 'Artifact Relay', email: 'relay@example.com' }],
      format: 'object',
      subkeys: [{ sign: true }]
    });
    signingKey = generated.privateKey;
    publicKey = signingKey.toPublic();
    manifest = buildCanonicalManifest();
  });

  describe('byte-exact round trip (issue 1)', () => {
    it('preserves trailing spaces and CRLF byte for byte', async () => {
      const signature = await signManifest({ input: manifest, signingKey });
      const result = await verifyManifest({
        input: manifest,
        signature,
        verificationKeys: [publicKey]
      });
      expect(result.valid).to.equal(true);
      expect(Buffer.from(result.data).equals(Buffer.from(manifest))).to.equal(true);
      expect(result.data.length).to.equal(manifest.length);
      // The exact three trailing spaces survive on every line.
      expect(result.data.filter((byte, index) => byte === 0x20 && manifest[index] === 0x20).length)
        .to.equal(manifest.filter(byte => byte === 0x20).length);
    });

    it('never strips trailing whitespace like the cleartext path did', async () => {
      const signature = await signManifest({ input: manifest, signingKey });
      const trimmed = encoder.encode(new TextDecoder().decode(manifest).replace(/ +\r\n/g, '\r\n'));
      expect(trimmed.length).to.be.below(manifest.length);
      await expect(isManifestSignatureValid({
        input: trimmed,
        signature,
        verificationKeys: [publicKey]
      })).to.eventually.equal(false);
    });

    it('rejects a single changed body byte', async () => {
      const signature = await signManifest({ input: manifest, signingKey });
      const tampered = manifest.slice();
      tampered[10] ^= 0x01;
      const result = await verifyManifest({
        input: tampered,
        signature,
        verificationKeys: [publicKey]
      });
      expect(result.valid).to.equal(false);
      await expect(isManifestSignatureValid({
        input: tampered,
        signature,
        verificationKeys: [publicKey]
      })).to.eventually.equal(false);
    });

    it('signs and verifies file paths and streams without buffering semantics', async () => {
      const dir = mkdtempSync(join(tmpdir(), 'manifest-'));
      try {
        const file = join(dir, 'manifest.txt');
        writeFileSync(file, manifest);
        const signatureOutput = await signManifest({ input: file, signingKey });
        const signature = await collectBytes(signatureOutput);
        const inputStream = Readable.toWeb(Readable.from(Buffer.from(manifest), { highWaterMark: 1 << 16 }));
        const result = await verifyManifest({
          input: inputStream,
          signature,
          verificationKeys: [publicKey]
        });
        expect(Buffer.from(result.data).equals(Buffer.from(manifest))).to.equal(true);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it('emits a binary detached signature that round-trips', async () => {
      const binarySignature = await signManifest({
        input: manifest,
        signingKey,
        format: 'binary'
      });
      const bytes = await collectBytes(binarySignature);
      expect(bytes[0] & 0x80).to.equal(0x80); // packet with old-format tag bit
      const result = await verifyManifest({
        input: manifest,
        signature: bytes,
        verificationKeys: [publicKey]
      });
      expect(result.valid).to.equal(true);
    });
  });

  describe('streaming memory and latency (issue 2)', () => {
    const LARGE_SIZE = 256 * 1024 * 1024;
    const MEMORY_LIMIT_MB = 400;
    const LATENCY_LIMIT_MS = 1200;

    function manifestStream(totalSize) {
      // Deterministic 1 MiB chunks avoid allocating the 256 MiB payload up front.
      const chunk = new Uint8Array(1 << 20);
      for (let index = 0; index < chunk.length; index++) {
        chunk[index] = index % 251;
      }
      let remaining = totalSize;
      return new ReadableStream({
        pull(controller) {
          const size = Math.min(chunk.length, remaining);
          controller.enqueue(chunk.subarray(0, size));
          remaining -= size;
          if (remaining === 0) {
            controller.close();
          }
        }
      });
    }

    function runMemoryChild(sizeMb) {
      return new Promise((resolve, reject) => {
        const child = fork(join(MODULE_DIR, 'memory-child.mjs'), [String(sizeMb)], {
          execArgv: ['--no-warnings', '--expose-gc'],
          stdio: ['ignore', 'pipe', 'inherit', 'ipc']
        });
        let output = '';
        child.stdout.on('data', chunk => { output += chunk; });
        child.on('exit', code => {
          if (code !== 0) {
            reject(new Error(`memory benchmark child exited with ${code}`));
            return;
          }
          resolve(JSON.parse(output.trim().split('\n').pop()));
        });
        child.on('error', reject);
      });
    }

    it('signs a 256 MiB stream without buffering and within 1200 ms (warmed)', async function() {
      this.timeout(30000); // eslint-disable-line no-invalid-this
      // Warm the crypto path so JIT/native initialization is not billed to the
      // measured run, matching how the long-lived signing service operates.
      await collectBytes(await signManifest({ input: manifestStream(4 * 1024 * 1024), signingKey }));
      const started = performance.now();
      const signature = await signManifest({ input: manifestStream(LARGE_SIZE), signingKey });
      expect(webStream.isStream(signature)).to.equal('web');
      const output = await collectBytes(signature);
      const elapsed = performance.now() - started;
      expect(output.length).to.be.greaterThan(0);
      expect(elapsed, `signing took ${elapsed} ms`).to.be.at.most(LATENCY_LIMIT_MS);
    });

    it('keeps peak RSS under 400 MiB for a 256 MiB manifest (isolated process)', async function() {
      this.timeout(60000); // eslint-disable-line no-invalid-this
      const result = await runMemoryChild(256);
      expect(result.signatureBytes).to.be.greaterThan(0);
      expect(result.elapsedMs).to.be.at.most(LATENCY_LIMIT_MS);
      expect(result.incrementalRssMb, `signing workload RSS ${result.incrementalRssMb} MiB`)
        .to.be.at.most(MEMORY_LIMIT_MB);
    });

    it('keeps an 8-package batch bounded at concurrency 2 (isolated process)', async function() {
      this.timeout(120000); // eslint-disable-line no-invalid-this
      // 8 x 64 MiB totals 512 MiB of input; with concurrency 2 only two
      // pipelines are live, so peak RSS must stay near the single-package level.
      const result = await new Promise((resolve, reject) => {
        const child = fork(join(MODULE_DIR, 'memory-child.mjs'), ['64', '8', '2'], {
          execArgv: ['--no-warnings', '--expose-gc'],
          stdio: ['ignore', 'pipe', 'inherit', 'ipc']
        });
        let output = '';
        child.stdout.on('data', chunk => { output += chunk; });
        child.on('exit', code => {
          if (code !== 0) {
            reject(new Error(`batch memory child exited with ${code}`));
            return;
          }
          resolve(JSON.parse(output.trim().split('\n').pop()));
        });
        child.on('error', reject);
      });
      expect(result.signatures).to.equal(8);
      expect(result.incrementalRssMb, `batch workload RSS ${result.incrementalRssMb} MiB`)
        .to.be.at.most(MEMORY_LIMIT_MB);
    });

    it('bounds a 20-package batch through the concurrency pool', async function() {
      this.timeout(60000); // eslint-disable-line no-invalid-this
      // Small payloads exercise scheduling/backpressure without re-hashing
      // 5 GiB in the test run; the child benchmark covers the large-file ceiling.
      let active = 0;
      let peakConcurrency = 0;
      const trackedStream = totalSize => {
        let remaining = totalSize;
        return new ReadableStream({
          start() {
            active += 1;
            peakConcurrency = Math.max(peakConcurrency, active);
          },
          pull(controller) {
            peakConcurrency = Math.max(peakConcurrency, active);
            const size = Math.min(1 << 20, remaining);
            controller.enqueue(new Uint8Array(size).fill(7));
            remaining -= size;
            if (remaining === 0) {
              active -= 1;
              controller.close();
            }
          },
          cancel() {
            active -= 1;
          }
        });
      };
      // Factories only run when a worker slot opens, so at most two input
      // streams (and their buffers) exist at any instant.
      const jobs = Array.from({ length: 20 }, () => () => ({
        input: trackedStream(2 * 1024 * 1024)
      }));
      let maxRss = process.memoryUsage.rss();
      const sampler = setInterval(() => {
        maxRss = Math.max(maxRss, process.memoryUsage.rss());
      }, 20);
      try {
        const signatures = await signManifestBatch(jobs, { signingKey, concurrency: 2 });
        expect(signatures).to.have.length(20);
        for (const signature of signatures) {
          expect(signature).to.be.a('string').and.not.empty;
        }
        expect(peakConcurrency).to.be.at.most(2);
        expect(active).to.equal(0);
        // The mocha baseline is high, but bounded concurrency keeps the delta
        // modest instead of scaling linearly with all twenty packages.
        expect(maxRss / 1048576).to.be.at.most(1200);
      } finally {
        clearInterval(sampler);
      }
    });

  });

  describe('subkey to primary key attribution (issue 3)', () => {
    let subkeyID;
    let primaryID;

    before(() => {
      primaryID = publicKey.getKeyID().toHex();
      subkeyID = publicKey.getSubkeys()[0].getKeyID().toHex();
      expect(subkeyID).to.not.equal(primaryID);
    });

    it('resolves a subkey issuer back to the primary key', async () => {
      const signature = await signManifest({ input: manifest, signingKey });
      const parsed = await openpgp.readSignature({ armoredSignature: signature });
      expect(parsed.packets[0].issuerKeyID.toHex()).to.equal(subkeyID);

      const keyring = createKeyring([publicKey]);
      expect(keyring.resolvePrimaryKeyID(parsed.packets[0].issuerKeyID)).to.equal(primaryID);
      expect(keyring.hasIssuer(subkeyID)).to.equal(true);
      expect(keyring.hasIssuer(primaryID)).to.equal(true);

      const result = await verifyManifest({
        input: manifest,
        signature,
        verificationKeys: keyring
      });
      expect(result.issuerKeyID).to.equal(subkeyID);
      expect(result.primaryKeyID).to.equal(primaryID);
      expect(result.fingerprint).to.equal(publicKey.getFingerprint());
    });

    it('reports an operational key-not-found error for an unknown issuer', async () => {
      const foreign = await openpgp.generateKey({
        userIDs: [{ name: 'Foreign', email: 'foreign@example.com' }],
        format: 'object'
      });
      const foreignSignature = await signManifest({ input: manifest, signingKey: foreign.privateKey });
      const keyring = createKeyring([publicKey]);
      await expect(verifyManifest({
        input: manifest,
        signature: foreignSignature,
        verificationKeys: keyring
      })).to.be.rejectedWith(/Could not find signing key with key ID/);
      expect(keyring.hasIssuer('0000000000000000')).to.equal(false);
    });

    it('attributes every signature in a 400-message batch without a mismatch', async () => {
      const keyring = createKeyring([publicKey]);
      const primaryIDHex = publicKey.getKeyID().toHex();
      for (let index = 0; index < 400; index++) {
        const body = encoder.encode(`manifest-${index}\r\n`);
        const signature = await signManifest({ input: body, signingKey });
        const parsed = await openpgp.readSignature({ armoredSignature: signature });
        expect(keyring.resolvePrimaryKeyID(parsed.packets[0].issuerKeyID)).to.equal(primaryIDHex);
      }
    });
  });

  describe('legacy downstream compatibility (issue 4)', () => {
    it('produces v4 signatures with the SHA-256 digest and CRC24 armor', async () => {
      expect(LEGACY_SIGNING_CONFIG.v6Keys).to.equal(false);
      const signature = await signManifest({ input: manifest, signingKey });
      const parsed = await openpgp.readSignature({ armoredSignature: signature });
      const packet = parsed.packets[0];
      expect(describeSignatureVersion(packet)).to.equal('v4');
      expect(packet.version).to.equal(4);
      expect(packet.hashAlgorithm).to.equal(openpgp.enums.hash.sha256);
      // CRC24 armor checksum: a line starting with '=' before the end marker.
      const lines = signature.trim().split('\n');
      expect(lines[lines.length - 2].startsWith('=')).to.equal(true);
    });

    it('interoperates with a locally installed GnuPG when available', async () => {
      const gpg = spawnSync('gpg', ['--version'], { encoding: 'utf8' });
      if (gpg.status !== 0) {
        this.skip(); // eslint-disable-line no-invalid-this
      }
      const dir = mkdtempSync(join(tmpdir(), 'gpg-manifest-'));
      const home = join(dir, 'gnupg');
      const manifestFile = join(dir, 'manifest.txt');
      const sigFile = `${manifestFile}.sig`;
      const keyFile = join(dir, 'pub.asc');
      try {
        mkdirSync(home, { recursive: true });
        chmodSync(home, 0o700);
        writeFileSync(manifestFile, manifest);
        writeFileSync(keyFile, publicKey.armor());
        const signature = await signManifest({ input: manifest, signingKey });
        writeFileSync(sigFile, signature);
        const importResult = spawnSync('gpg', ['--batch', '--homedir', home, '--import', keyFile], { encoding: 'utf8' });
        expect(importResult.status).to.equal(0);
        const verifyResult = spawnSync(
          'gpg',
          ['--batch', '--homedir', home, '--verify', sigFile, manifestFile],
          { encoding: 'utf8' }
        );
        expect(verifyResult.status, verifyResult.stderr).to.equal(0);
        expect(verifyResult.stderr).to.match(/Good signature/);
        // GnuPG names the signing subkey fingerprint on the "using ... key" line,
        // while still attributing the message to the primary key below it. Its
        // spacing varies, so compare on whitespace-stripped hex instead.
        const signingFingerprint = publicKey.getSubkeys()[0].getFingerprint().toUpperCase();
        const printedFingerprints = verifyResult.stderr
          .toUpperCase()
          .replace(/\s+/g, '');
        expect(printedFingerprints).to.include(signingFingerprint);
        expect(verifyResult.stderr).to.match(/Primary key fingerprint/);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
});
