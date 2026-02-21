const crypto = require('crypto');

/**
 * Computes the Bitcoin standard double-SHA256 hash of a buffer.
 *
 * This is the core hashing algorithm used throughout the Bitcoin protocol,
 * applied to transaction data, block headers, scripts, and more.
 * It is defined as: SHA256(SHA256(data))
 *
 * @param {Buffer} buffer - The input data to hash.
 * @returns {Buffer} A 32-byte Buffer containing the double-SHA256 digest.
 */
function doubleSha256(buffer) {
  // First SHA256 pass
  const firstHash = crypto.createHash('sha256').update(buffer).digest();

  // Second SHA256 pass on the result of the first — this is the Bitcoin standard
  const secondHash = crypto.createHash('sha256').update(firstHash).digest();

  return secondHash;
}

/**
 * Computes the Merkle root of a list of transaction IDs.
 * 
 * The Merkle root is the root hash of the Merkle tree containing all transactions
 * in a block. It is computed by:
 * 1. Starting with the list of transaction hashes (txids)
 * 2. Hashing pairs of hashes together iteratively
 * 3. If the list has an odd number of elements, the last element is paired with itself
 * 4. Continuing until only one hash remains (the root)
 * 
 * @param {string[]} txids - Array of transaction IDs (txids) in hex format (big-endian)
 * @returns {string} The Merkle root as a hex string (big-endian)
 */
function computeMerkleRoot(txids) {
  // Convert txids from big-endian hex to little-endian buffers for hashing
  let hashes = txids.map(txid => {
    const buf = Buffer.from(txid, 'hex');
    return buf.reverse();
  });

  // Build the Merkle tree by repeatedly hashing pairs until one hash remains
  while (hashes.length > 1) {
    const nextLevel = [];

    for (let i = 0; i < hashes.length; i += 2) {
      const left = hashes[i];
      // If odd number of hashes at this level, pair the last one with itself
      const right = hashes[i + 1] || left;

      // Concatenate left and right, then double-hash
      const combined = Buffer.concat([left, right]);
      const paired = doubleSha256(combined);
      nextLevel.push(paired);
    }

    hashes = nextLevel;
  }

  // The final hash is the Merkle root; convert back to big-endian hex for display
  return hashes[0].reverse().toString('hex');
}

module.exports = { doubleSha256, computeMerkleRoot };
