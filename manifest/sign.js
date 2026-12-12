/**
 * @fileoverview Streaming, byte-exact detached signing for artifact manifests.
 *
 * The previous cleartext-signing flow normalized line endings to LF and
 * stripped trailing whitespace, so a round trip never reproduced the original
 * bytes. Detached OpenPGP signatures over a *binary* literal data packet sign
 * the exact byte sequence instead: no EOL canonicalization and no whitespace
 * removal, while a single changed byte still fails verification.
 *
 * Large manifests are piped through the signer as web streams, so the full
 * payload is never buffered. A bounded concurrency pool keeps batch memory
 * flat instead of opening one signature stream per package.
 * @access public
 */

import { Readable } from 'node:stream';
import { createReadStream } from 'node:fs';
import * as openpgp from 'openpgp';
import * as stream from '@openpgp/web-stream-tools';
import { LEGACY_SIGNING_CONFIG } from './config.js';

/**
 * Normalize any supported manifest input into binary message input.
 * File paths are opened with a 1 MiB high-water mark so backpressure limits
 * how much of a large file is resident at any point; already-buffered bytes
 * are passed through untouched so small manifests resolve to a concrete
 * signature instead of a stream.
 * @param {string|Uint8Array|ReadableStream<Uint8Array>} input - Manifest bytes,
 * a path to a manifest file, or a binary readable stream.
 * @returns {Uint8Array|ReadableStream<Uint8Array>} Raw manifest input.
 */
function toBinaryInput(input) {
  if (typeof input === 'string') {
    return Readable.toWeb(createReadStream(input, { highWaterMark: 1 << 20 }));
  }
  if (stream.isUint8Array(input) || stream.isStream(input)) {
    return input;
  }
  throw new Error('signManifest: input must be a file path, Uint8Array, or binary stream');
}

/**
 * Create a detached OpenPGP signature over the raw manifest bytes.
 *
 * The manifest is wrapped in a binary literal data packet, so every byte is
 * signed verbatim: CRLF line endings and trailing spaces are preserved and any
 * modification of the body invalidates the signature.
 * @param {Object} options
 * @param {string|Uint8Array|ReadableStream<Uint8Array>} options.input - Manifest.
 * @param {openpgp.PrivateKey} options.signingKey - Decrypted private signing key.
 * @param {'armored'|'binary'} [options.format='armored'] - Signature output format.
 * Armored output keeps the CRC24 footer understood by decade-old GnuPG gateways.
 * @param {Date} [options.date] - Signature creation time.
 * @param {Object} [options.config] - OpenPGP config override; defaults to the
 * legacy-compatible signing config.
 * @returns {Promise<string|Uint8Array|ReadableStream>} The detached signature.
 * Stream inputs return streams that must be drained by the caller; buffered
 * inputs resolve to an armored string or a binary Uint8Array.
 * @async
 */
export async function signManifest({
  input,
  signingKey,
  format = 'armored',
  date = new Date(),
  config = LEGACY_SIGNING_CONFIG
}) {
  if (!signingKey) {
    throw new Error('signManifest: a decrypted signingKey is required');
  }
  const message = await openpgp.createMessage({ binary: toBinaryInput(input) });
  return openpgp.sign({
    message,
    signingKeys: [signingKey],
    detached: true,
    format,
    date,
    config
  });
}

/**
 * Drain a signature stream without retaining intermediate chunks. Buffered
 * inputs are returned unchanged.
 * @param {ReadableStream|Uint8Array|string} data - Stream, bytes, or string.
 * @returns {Promise<Uint8Array|string>} The fully collected output.
 */
export async function collectBytes(data) {
  if (stream.isUint8Array(data) || typeof data === 'string') {
    return data;
  }
  return stream.readToEnd(data);
}

/**
 * Sign a batch of manifests with a bounded number of concurrent signers.
 *
 * Unbounded `Promise.all` over hundreds of megabyte-sized manifests buffers
 * every input at once and exhausts memory. The pool keeps at most
 * `concurrency` signatures in flight while preserving input order in the
 * returned array. Jobs may be plain option objects or zero-argument factory
 * functions returning such an object; factories are invoked only when a worker
 * slot opens, so a streamed file is not opened (and its buffers not allocated)
 * before the pool can actually sign it.
 * @param {Array<Object|Function>} jobs - One options object, or a factory that
 * returns one, per manifest.
 * @param {Object} [options]
 * @param {openpgp.PrivateKey} [options.signingKey] - Default signing key for
 * every job that does not provide its own.
 * @param {number} [options.concurrency=2] - Maximum simultaneous signatures.
 * @param {boolean} [options.collect=true] - Drain each signature as soon as it
 * is produced. Keeping the raw streams in the result array lets their internal
 * passive clones retain the full payload, which re-introduces the batch memory
 * blow-up; collecting eagerly keeps peak memory flat. Set `false` only when the
 * caller will pipe every result onward immediately.
 * @returns {Promise<Array>} Signatures (collected by default) in job order.
 * @async
 */
export async function signManifestBatch(jobs, { signingKey, concurrency = 2, collect = true } = {}) {
  if (!Array.isArray(jobs)) {
    throw new Error('signManifestBatch: jobs must be an array');
  }
  if (concurrency < 1) {
    throw new Error('signManifestBatch: concurrency must be at least 1');
  }
  const results = new Array(jobs.length);
  let nextIndex = 0;
  const worker = async () => {
    while (nextIndex < jobs.length) {
      const index = nextIndex++;
      const job = typeof jobs[index] === 'function' ? await jobs[index]() : jobs[index];
      const signature = await signManifest({ signingKey, ...job });
      results[index] = collect ? await collectBytes(signature) : signature;
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, worker));
  return results;
}
