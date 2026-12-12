/**
 * @fileoverview Verification of detached manifest signatures with signer attribution.
 *
 * Verification runs over the same raw bytes that were signed, so a manifest is
 * accepted only when it is byte-for-byte identical to what the signer produced;
 * re-adding stripped trailing spaces never passes, and a single changed body
 * byte fails the digest check. Each verified signature is attributed to the
 * owning primary key via {@link module:manifest/keyring~ManifestKeyring}.
 * @access public
 */

import { Readable } from 'node:stream';
import { createReadStream } from 'node:fs';
import * as openpgp from 'openpgp';
import * as stream from '@openpgp/web-stream-tools';
import { createKeyring } from './keyring.js';

/**
 * Normalize a manifest input into a binary stream or Uint8Array.
 * @param {string|Uint8Array|ReadableStream<Uint8Array>} input - Manifest.
 * @returns {Uint8Array|ReadableStream<Uint8Array>} Binary message input.
 */
function toBinary(input) {
  if (typeof input === 'string') {
    return Readable.toWeb(createReadStream(input, { highWaterMark: 1 << 20 }));
  }
  if (stream.isUint8Array(input) || stream.isStream(input)) {
    return input;
  }
  throw new Error('verifyManifest: input must be a file path, Uint8Array, or binary stream');
}

/**
 * Parse a detached signature given as armored text or binary bytes.
 * @param {string|Uint8Array} signature - Detached signature.
 * @returns {Promise<openpgp.Signature>} Parsed signature object.
 */
async function parseSignature(signature) {
  if (typeof signature === 'string') {
    return openpgp.readSignature({ armoredSignature: signature });
  }
  return openpgp.readSignature({ binarySignature: signature });
}

/**
 * Verify a detached signature over raw manifest bytes and attribute it to the
 * primary key of the signer.
 * @param {Object} options
 * @param {string|Uint8Array|ReadableStream<Uint8Array>} options.input - Manifest.
 * @param {string|Uint8Array} options.signature - Detached OpenPGP signature.
 * @param {Array<object>|ManifestKeyring} options.verificationKeys - Public keys
 * or a prebuilt {@link ManifestKeyring}.
 * @param {Date} [options.date] - Verification reference time.
 * @param {Object} [options.config] - OpenPGP config override.
 * @returns {Promise<{valid: boolean, primaryKeyID: string|null, issuerKeyID: string,
 * fingerprint: string|null, data: Uint8Array}>} Verification outcome and the
 * exact bytes that were checked.
 * @throws When the signature is malformed or no loaded key owns the issuer.
 * @async
 */
export async function verifyManifest({
  input,
  signature,
  verificationKeys,
  date = new Date(),
  config
}) {
  const keyring = !Array.isArray(verificationKeys) && verificationKeys instanceof Object &&
    typeof verificationKeys.resolvePrimaryKeyID === 'function' ?
    verificationKeys : createKeyring(verificationKeys);
  const parsedSignature = await parseSignature(signature);
  const issuerKeyID = parsedSignature.packets[0].issuerKeyID;
  const primaryKeyID = keyring.resolvePrimaryKeyID(issuerKeyID);
  if (primaryKeyID === null) {
    // Preserve the operational symptom from the incident while naming both IDs.
    throw new Error(
      `Could not find signing key with key ID ${issuerKeyID.toHex()} ` +
      '(no loaded primary key or subkey matches this issuer)'
    );
  }
  const ownerKey = keyring.getOwnerKey(issuerKeyID);
  const message = await openpgp.createMessage({ binary: toBinary(input) });
  const result = await openpgp.verify({
    message,
    signature: parsedSignature,
    verificationKeys: [ownerKey],
    date,
    format: 'binary',
    config
  });

  // Drain the literal data first: the digest only completes once the input
  // stream is consumed, so awaiting `verified` before the data stream would
  // deadlock for streamed manifests.
  const data = await stream.readToEnd(result.data);
  let valid = true;
  try {
    await Promise.all(result.signatures.map(item => item.verified));
  } catch {
    valid = false;
  }
  return {
    valid,
    issuerKeyID: issuerKeyID.toHex(),
    primaryKeyID,
    fingerprint: ownerKey.getFingerprint(),
    data
  };
}

/**
 * Convenience guard returning a boolean instead of throwing on digest failure.
 * Unknown issuers still throw, since a missing key is an operational error
 * rather than a failed signature.
 * @param {Object} options - Same options as {@link verifyManifest}.
 * @returns {Promise<boolean>} Whether the signature is valid for the bytes.
 * @async
 */
export async function isManifestSignatureValid(options) {
  const { valid } = await verifyManifest(options);
  return valid;
}
