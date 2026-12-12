/**
 * @fileoverview Signer attribution that maps signing subkeys to their primary key.
 *
 * OpenPGP detached signatures carry the Key ID of the packet that performed
 * the signing operation, which is normally a signing *subkey*. The key booklet
 * used by operations is indexed by the *primary* Key ID, so a direct lookup of
 * the issuer Key ID reported "key not found" for every message. This keyring
 * indexes whole keys and resolves any issuer (primary or subkey) back to the
 * primary key that owns it.
 * @access public
 */

/**
 * Container of trusted verification keys with subkey-aware issuer resolution.
 */
export class ManifestKeyring {
  constructor() {
    /** @type {Map<string, object>} Primary Key ID (hex) -> public Key. */
    this._keysByPrimaryID = new Map();
    /** @type {Map<string, string>} Any Key ID (hex) -> owner primary Key ID. */
    this._issuerToPrimary = new Map();
  }

  /**
   * Add a public key, indexing its primary key and every bound subkey.
   * Re-adding the same primary key is a no-op.
   * @param {object} key - OpenPGP.js public Key (primary plus subkeys).
   */
  addKey(key) {
    const primaryID = key.getKeyID().toHex();
    if (this._keysByPrimaryID.has(primaryID)) {
      return;
    }
    this._keysByPrimaryID.set(primaryID, key);
    for (const ownedKey of key.getKeys()) {
      this._issuerToPrimary.set(ownedKey.getKeyID().toHex(), primaryID);
    }
  }

  /**
   * Resolve the primary Key ID that owns an issuer Key ID found on a
   * signature. Both primary-key and subkey signatures resolve correctly.
   * @param {object|string} issuerKeyID - OpenPGP.js KeyID instance or hex.
   * @returns {string|null} Primary Key ID hex, or `null` when none of the
   * loaded keys owns the issuer.
   */
  resolvePrimaryKeyID(issuerKeyID) {
    const hex = typeof issuerKeyID === 'string' ? issuerKeyID : issuerKeyID.toHex();
    return this._issuerToPrimary.get(hex) ?? null;
  }

  /**
   * Return the full public key that owns an issuer Key ID.
   * @param {object|string} issuerKeyID - KeyID on the signature.
   * @returns {object|null} Owning public Key, or `null` if unknown.
   */
  getOwnerKey(issuerKeyID) {
    const primaryID = this.resolvePrimaryKeyID(issuerKeyID);
    return primaryID === null ? null : this._keysByPrimaryID.get(primaryID);
  }

  /**
   * Indicate whether an issuer belongs to any loaded key. A missing key is a
   * definite "unknown" rather than a guess, so attribution never misfires.
   * @param {object|string} issuerKeyID - KeyID on the signature.
   * @returns {boolean} Whether the issuer is owned by a loaded key.
   */
  hasIssuer(issuerKeyID) {
    return this.resolvePrimaryKeyID(issuerKeyID) !== null;
  }

  /** Number of distinct primary keys in the keyring. */
  get size() {
    return this._keysByPrimaryID.size;
  }
}

/**
 * Build a keyring from an array of public keys.
 * @param {Array<object>} keys - OpenPGP.js public keys.
 * @returns {ManifestKeyring} Populated keyring.
 */
export function createKeyring(keys = []) {
  const keyring = new ManifestKeyring();
  for (const key of keys) {
    keyring.addKey(key);
  }
  return keyring;
}
