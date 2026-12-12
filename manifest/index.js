/**
 * @fileoverview Public entry point for the artifact-manifest signing service.
 * @access public
 */

export { signManifest, signManifestBatch, collectBytes } from './sign.js';
export { verifyManifest, isManifestSignatureValid } from './verify.js';
export { ManifestKeyring, createKeyring } from './keyring.js';
export { LEGACY_SIGNING_CONFIG, describeSignatureVersion } from './config.js';
