// rea-remake-anything — Shannon entropy estimation.

/**
 * Shannon entropy of a buffer region (bits per byte, 0..8).
 * @param {Buffer} buf
 * @param {number} [start]
 * @param {number} [end]
 * @returns {number}
 */
export function shannon(buf, start = 0, end = buf.length) {
  const counts = new Float64Array(256);
  const len = end - start;
  if (len <= 0) return 0;
  for (let i = start; i < end; i++) counts[buf[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const p = counts[i] / len;
    if (p > 0) entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Whole-file entropy plus per-chunk entropy with the highest-entropy chunk.
 * High entropy (~7.5+) usually means compressed or encrypted data.
 * @param {Buffer} buf
 * @param {{chunkSize?: number}} [opts]
 */
export function entropyProfile(buf, { chunkSize = 4096 } = {}) {
  const whole = shannon(buf);
  const chunks = [];
  let maxChunk = { index: -1, entropy: -1, offset: 0 };
  for (let off = 0; off < buf.length; off += chunkSize) {
    const e = shannon(buf, off, Math.min(buf.length, off + chunkSize));
    chunks.push(e);
    if (e > maxChunk.entropy) maxChunk = { index: chunks.length - 1, entropy: e, offset: off };
  }
  let packed = 0;
  for (const e of chunks) if (e >= 7.5) packed++;
  return {
    whole,
    chunkSize,
    chunks: chunks.length,
    packedChunks: packed,
    packedRatio: chunks.length ? packed / chunks.length : 0,
    maxChunk,
    verdict: whole >= 7.5 ? "high-entropy (likely compressed or encrypted)" : whole >= 5 ? "medium-entropy (mixed data)" : "low-entropy (likely plain text or structured data)",
  };
}

export default entropyProfile;
