# Artifact Manifest Signing

Byte-exact, streaming detached OpenPGP signing for artifact repository
manifests. This package replaces the migration that swapped the `gpg`
command line for a JS cleartext-signing call. It addresses the four
handover incidents and keeps every acceptance guarantee from the ticket.

## Why the cleartext flow was wrong

OpenPGP cleartext signatures (`openpgp.createCleartextMessage` + sign)
canonicalize the text before hashing:

- line endings are normalized to LF (`CRLF` becomes `LF`);
- trailing whitespace is removed from every line
  (`util.removeTrailingSpaces`);
- the verifier applies the same canonicalization, so a signature still
  "verifies" even though the bytes on disk no longer match the original.

That explains the reported symptoms: 23 lines lost their three trailing
spaces, the 6892-byte file came back as 6481 bytes, and only a change to
the canonicalized body ever failed verification.

This package signs the **raw manifest bytes** with a detached signature
over a *binary* literal data packet instead. Nothing is canonicalized, so
the signed and verified content is byte-for-byte identical.

## The four fixes

### 1. Byte-exact round trip

`signManifest` / `verifyManifest` operate on binary input. CRLF and
trailing spaces survive untouched, re-adding stripped whitespace never
validates, and a single changed body byte fails the digest check.

### 2. Streaming memory and latency

Large manifests are piped as web streams with backpressure; the full file
is never buffered. Measured on a 256 MiB manifest:

| approach | time | peak RSS |
| --- | --- | --- |
| buffered (incident) | ~1380 ms | ~1.1–1.4 GiB |
| streaming (`signManifest`) | ~350–700 ms | ~330–360 MiB |

`signManifestBatch` adds a bounded concurrency pool with **lazy input
factories**. Constructing all input streams up front allocates every
backing buffer immediately and reproduces the 5 GiB blow-up, so factories
are only invoked when a worker slot is free. Signatures are collected as
soon as they are produced so their internal passive clones cannot retain
the payload. An 8 x 64 MiB batch at concurrency 2 stays around 340 MiB.

### 3. Subkey-to-primary attribution

Detached signatures carry the Key ID of the signing packet, normally a
signing **subkey**, while the operations key booklet is indexed by
**primary** Key ID. `ManifestKeyring` indexes each loaded key together
with all bound subkeys and resolves any issuer back to its owner primary
key. Unknown issuers are reported explicitly
(`Could not find signing key with key ID ...`) instead of being guessed,
so attribution has zero false matches.

### 4. Legacy downstream compatibility

`LEGACY_SIGNING_CONFIG` keeps signatures on the v4 packet profile with the
RFC 4880 mandatory-to-implement SHA-256 digest, and armored output keeps
the CRC24 checksum. Both armored and binary detached signatures are
supported, and the suite cross-verifies against a locally installed
GnuPG.

## Usage

```js
import { createReadStream } from 'node:fs';
import { Readable } from 'node:stream';
import * as openpgp from 'openpgp';
import {
  signManifest,
  signManifestBatch,
  verifyManifest,
  createKeyring
} from './manifest/index.js';

const privateKey = await openpgp.decryptKey({
  privateKey: await openpgp.readPrivateKey({ armoredKey }),
  passphrase
});

// Buffered or streamed input; a path opens a backpressured file stream.
const signature = await signManifest({
  input: Readable.toWeb(createReadStream('manifest.txt')),
  signingKey: privateKey
});

// Lazy factories keep batch memory flat.
const signatures = await signManifestBatch(
  paths.map(path => () => ({ input: path })),
  { signingKey: privateKey, concurrency: 2 }
);

const keyring = createKeyring([publicKey]);
const result = await verifyManifest({
  input: manifestBytes,
  signature,
  verificationKeys: keyring
});
// result.valid, result.primaryKeyID (owner), result.issuerKeyID (subkey),
// result.fingerprint, result.data (exact verified bytes)
```

## API

- `signManifest({ input, signingKey, format?, date?, config? })` — detached
  binary/armored signature over raw bytes; `input` is a path, `Uint8Array`,
  or binary web stream.
- `signManifestBatch(jobs, { signingKey?, concurrency?, collect? })` — bounded
  pool; `jobs` are option objects or zero-argument factories.
- `collectBytes(data)` — drain a signature stream without retaining chunks.
- `verifyManifest({ input, signature, verificationKeys, date?, config? })` —
  verify and attribute the signature; throws on unknown issuer, returns
  `{ valid, issuerKeyID, primaryKeyID, fingerprint, data }`.
- `isManifestSignatureValid(options)` — boolean guard; unknown issuers still
  throw.
- `ManifestKeyring` / `createKeyring(keys)` — subkey-aware issuer resolution.
- `LEGACY_SIGNING_CONFIG` — v4 + SHA-256 profile for old gateways.

## Tests

```sh
npx mocha --timeout 120000 test/manifest-runner.js
```

The suite covers byte fidelity, tamper rejection, isolated-process memory
and latency ceilings, bounded batch concurrency, subkey attribution across
400 messages, and a real GnuPG cross-verification when `gpg` is installed.
