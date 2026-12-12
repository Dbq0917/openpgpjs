/**
 * Isolated memory benchmark for streaming manifest signing.
 *
 * The mocha process already carries a large RSS baseline from the test
 * loader, so peak memory is measured in a clean child process, mirroring
 * test/benchmarks/memory_usage.js. The child prints one JSON result line.
 * @access private
 */

import * as openpgp from 'openpgp';
import { signManifest, signManifestBatch, collectBytes } from '../../manifest/index.js';

const sizeMb = Number(process.argv[2] || 256);
const batchCount = Number(process.argv[3] || 1);
const concurrency = Number(process.argv[4] || 2);
const totalBytes = sizeMb * 1024 * 1024;

const generated = await openpgp.generateKey({
  type: 'rsa',
  rsaBits: 3072,
  userIDs: [{ name: 'Memory Probe', email: 'probe@example.com' }],
  format: 'object'
});

// Baseline after the library is loaded and the key materialized, so the
// reported delta isolates the signing workload (buffers/hashes) rather than
// inherited/shared pages when this process is forked under mocha.
const readyRssMb = process.memoryUsage.rss() / 1048576;

// When GC is exposed, collect before sampling so the metric reflects memory the
// workload actually retains rather than garbage awaiting a deferred sweep.
const sampleRss = () => {
  if (typeof globalThis.gc === 'function') {
    globalThis.gc();
  }
  return process.memoryUsage.rss();
};

const chunk = new Uint8Array(1 << 20);
for (let index = 0; index < chunk.length; index += 1) {
  chunk[index] = index % 251;
}

const manifestStream = () => {
  let remaining = totalBytes;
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
};

let peakRss = process.memoryUsage.rss();
const sampler = setInterval(() => {
  peakRss = Math.max(peakRss, sampleRss());
}, 5);

const started = performance.now();
let outputs;
if (batchCount > 1) {
  // Factories defer stream (and thus buffer) allocation until a worker slot
  // is free, which is what keeps peak memory flat under batching.
  const jobs = Array.from({ length: batchCount }, () => () => ({ input: manifestStream() }));
  const signatures = await signManifestBatch(jobs, { signingKey: generated.privateKey, concurrency });
  outputs = await Promise.all(signatures.map(signature => collectBytes(signature)));
} else {
  const signature = await signManifest({ input: manifestStream(), signingKey: generated.privateKey });
  outputs = [await collectBytes(signature)];
}
const elapsedMs = performance.now() - started;
clearInterval(sampler);
peakRss = Math.max(peakRss, sampleRss());

process.stdout.write(`${JSON.stringify({
  peakRssMb: peakRss / 1048576,
  incrementalRssMb: peakRss / 1048576 - readyRssMb,
  elapsedMs,
  signatures: outputs.length,
  signatureBytes: outputs[0].length
})}\n`);
