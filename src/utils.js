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

module.exports = { doubleSha256 };
