/**
 * @fileoverview Compatibility-focused OpenPGP configuration for manifest signing.
 *
 * Downstream includes systems still running GnuPG deployments from a decade
 * ago, so signatures stay on the v4 packet profile and the mandatory-to-
 * implement SHA-256 digest instead of newer v6 packets or SHA-512-only
 * preferences. Armored output continues to carry the CRC24 checksum handled
 * by the default armor writer.
 * @access public
 */

import * as openpgp from 'openpgp';

const { enums, config: defaultConfig } = openpgp;

/**
 * OpenPGP config used when signing manifests for heterogeneous downstream
 * systems. It is a fresh object, so callers can further tweak it without
 * mutating the global `openpgp.config`.
 * @type {Object}
 */
export const LEGACY_SIGNING_CONFIG = {
  ...defaultConfig,
  // v4 keys/signatures remain parseable by the oldest supported gateways.
  v6Keys: false,
  // SHA-256 is the RFC 4880 mandatory-to-implement digest algorithm.
  preferredHashAlgorithm: enums.hash.sha256,
  // Keep deterministic-salt hardening off so very old parsers do not choke on
  // the non-critical notation data it relies on.
  nonDeterministicSignaturesViaNotation: false
};

/**
 * Return the profile name of an OpenPGP signature packet, used when deciding
 * whether a produced signature is safe for the legacy gateway fleet.
 * @param {openpgp.SignaturePacket} signaturePacket - Parsed signature packet.
 * @returns {'v4'|'v6'|`v${number}`} Signature version label.
 */
export function describeSignatureVersion(signaturePacket) {
  return `v${signaturePacket.version}`;
}
