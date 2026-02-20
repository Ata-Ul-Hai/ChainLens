const { BufferCursor } = require('./cursor.js');

class Block {
  /**
   * Parses the Bitcoin block header preceded by the 8-byte network separator.
   * 
   * Structure:
   * - 4 bytes: Network Magic (identifies the Bitcoin network: mainnet, testnet, etc.)
   * - 4 bytes: Block Size (total size of the block in bytes, little-endian)
   * - 80 bytes: Block Header
   *   - 4 bytes: Version
   *   - 32 bytes: Previous Block Hash
   *   - 32 bytes: Merkle Root
   *   - 4 bytes: Timestamp
   *   - 4 bytes: Bits (compact difficulty target)
   *   - 4 bytes: Nonce
   *
   * @param {BufferCursor} cursor - A BufferCursor positioned at the start of the network separator
   * @returns {Object} Parsed block header fields
   */
  static parseHeader(cursor) {
    // ===== NETWORK SEPARATOR (8 bytes total) =====

    // Read 4 bytes: Network Magic
    // This identifies which Bitcoin network the block belongs to (mainnet = 0xD9B4BEF9).
    // Little-endian UInt32 format.
    const networkMagic = cursor.readUInt32LE();

    // Read 4 bytes: Block Size
    // Total size in bytes of the block (header + transaction count + all transactions).
    // Little-endian UInt32 format.
    const blockSize = cursor.readUInt32LE();

    // ===== BLOCK HEADER (80 bytes total) =====

    // Read 4 bytes: Version
    // Block version number indicating which set of block validation rules to follow.
    // Little-endian UInt32 format.
    const version = cursor.readUInt32LE();

    // Read 32 bytes: Previous Block Hash
    // SHA-256d hash of the previous block's header, linking this block to the blockchain.
    // Bitcoin displays hashes in big-endian (reversed) order, but stores them in
    // little-endian in the serialized block. We must isolate the bytes with Buffer.alloc()
    // and .copy() BEFORE reversing to avoid mutating the underlying cursor buffer.
    const prevBlockHashBytes = cursor.readBytes(32);
    const prevBlockHashIsolated = Buffer.alloc(32);
    prevBlockHashBytes.copy(prevBlockHashIsolated);
    const prevBlockHash = prevBlockHashIsolated.reverse().toString('hex');

    // Read 32 bytes: Merkle Root
    // SHA-256d hash of the root of the Merkle tree of all transactions in this block.
    // Like the previous block hash, this is stored in little-endian but displayed in
    // big-endian. We isolate the memory before reversing to prevent in-place mutation.
    const merkleRootBytes = cursor.readBytes(32);
    const merkleRootIsolated = Buffer.alloc(32);
    merkleRootBytes.copy(merkleRootIsolated);
    const merkleRoot = merkleRootIsolated.reverse().toString('hex');

    // Read 4 bytes: Timestamp
    // Unix epoch timestamp (seconds since 1970-01-01 00:00:00 UTC) when the miner
    // started hashing the block header. Little-endian UInt32 format.
    const timestamp = cursor.readUInt32LE();

    // Read 4 bytes: Bits (Difficulty Target)
    // Compact representation of the difficulty target for this block's proof-of-work.
    // This is a special compact format that encodes a 256-bit target value.
    // We read it as 4 raw bytes, reverse them for big-endian display, and return as hex.
    const bitsBytes = cursor.readBytes(4);
    const bitsIsolated = Buffer.alloc(4);
    bitsBytes.copy(bitsIsolated);
    const bits = bitsIsolated.reverse().toString('hex');

    // Read 4 bytes: Nonce
    // An arbitrary number that miners iterate to find a valid proof-of-work hash.
    // Little-endian UInt32 format.
    const nonce = cursor.readUInt32LE();

    return {
      networkMagic,
      blockSize,
      version,
      prevBlockHash,
      merkleRoot,
      timestamp,
      bits,
      nonce
    };
  }
}

module.exports = Block;
