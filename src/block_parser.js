const fs = require('fs');
const crypto = require('crypto');
const zlib = require('zlib');
const { BufferCursor } = require('./cursor.js');
const { xorDecode } = require('./xor.js');
const Block = require('./block.js');
const Transaction = require('./transaction.js');
const { decompressAmount, decompressScript } = require('./undo.js');
const { doubleSha256, computeMerkleRoot } = require('./utils.js');
const { decodeBip34Height } = require('./coinbase.js');

/**
 * Parses a block by synchronizing two streams: the .dat block file (blk) and
 * the undo file (rev), both XOR-decoded using a key from xor.dat.
 * 
 * Executes in strict sequence (see steps 1-11 in implementation):
 * 1. Read and decompress blk and rev files (handling .gz if present)
 * 2. For each block in the stream:
 *    a. Read BLK header (4-byte magic, 4-byte size, 80-byte header)
 *    b. Parse all transactions (coinbase first without prevouts)
 *    c. Read REV header (4-byte magic, 4-byte size)
 *    d. Read REV undo tx count
 *    e. For each non-coinbase tx, read undo data in sync with BLK
 *    f. Read 32-byte checksum to realign REV stream
 *    g. Compute Merkle root and write JSON
 * 
 * @param {string} blkPath - Path to the block file (.dat or .dat.gz)
 * @param {string} revPath - Path to the undo file (.dat or .dat.gz)
 * @param {string} xorPath - Path to the XOR key file
 */
function parseBlockFiles(blkPath, revPath, xorPath) {
  // ===== STEP 1: READ AND DECODE FILES =====

  // Read the XOR key
  const xorKey = fs.readFileSync(xorPath);

  // Read block file, optionally decompress if gzipped, then XOR decode
  let blkBuffer = fs.readFileSync(blkPath);
  if (blkBuffer.length >= 2 && blkBuffer[0] === 0x1f && blkBuffer[1] === 0x8b) {
    blkBuffer = zlib.gunzipSync(blkBuffer);
  }
  const blkDecoded = xorDecode(blkBuffer, xorKey);
  const blkCursor = new BufferCursor(blkDecoded);

  // Read undo file, optionally decompress if gzipped, then XOR decode
  let revBuffer = fs.readFileSync(revPath);
  if (revBuffer.length >= 2 && revBuffer[0] === 0x1f && revBuffer[1] === 0x8b) {
    revBuffer = zlib.gunzipSync(revBuffer);
  }
  const revDecoded = xorDecode(revBuffer, xorKey);
  const revCursor = new BufferCursor(revDecoded);

  // Ensure output directory exists
  const outDir = './out';
  if (!fs.existsSync(outDir)) {
    fs.mkdirSync(outDir, { recursive: true });
  }

  // ===== STEP 2: SETUP CURSORS (already done above) =====

  // ===== STEP 3: MAIN BLOCK PARSING LOOP =====

  const parsedBlocks = [];
  while (blkCursor.offset < blkCursor.buffer.length) {
    // ===== STEP 4: BLK STREAM HEADER =====

    // Record the offset at the START of this block (before reading anything)
    const blockStartOffset = blkCursor.offset;

    // Block.parseHeader reads:
    // - 4 bytes: Network Magic
    // - 4 bytes: Block Size
    // - 80 bytes: Block Header
    const headerData = Block.parseHeader(blkCursor);

    // The 80-byte header starts at blockStartOffset + 8 (after magic + size)
    const headerStartOffset = blockStartOffset + 8;
    const headerBytes = blkDecoded.subarray(headerStartOffset, headerStartOffset + 80);
    const blockHashReversed = doubleSha256(headerBytes);
    const blockHash = blockHashReversed.reverse().toString('hex');

    // ===== STEP 5: BLK TX COUNT =====

    const txCount = Number(blkCursor.readVarInt());

    // ===== STEP 6: BLK COINBASE =====

    const coinbase = Transaction.parseFromCursor(blkCursor, []);
    const bip34Height = decodeBip34Height(coinbase.inputs[0].scriptSig);

    // ===== STEP 7: REV STREAM HEADER =====

    const revMagic = revCursor.readUInt32LE();
    const revSize = revCursor.readUInt32LE();
    // Record the position right after the revSize field — this is the start of the block's undo payload.
    // After processing all undo records, we'll use revSize to jump the cursor to the exact end
    // of this block's data (undo payload + 32-byte checksum), preventing any cumulative drift.
    const revBlockPayloadStart = revCursor.offset;

    // ===== STEP 8: REV UNDO TX COUNT =====

    // Note: Standard CompactSize VarInt (NOT Base128)
    // This count equals txCount - 1 (no undo data for coinbase)
    const undoTxCount = Number(revCursor.readVarInt());

    // ===== INITIALIZE BLOCK STATS =====

    let totalFeesSats = 0;
    let totalWeight = 0;
    const scriptTypeTally = { inputs: {}, outputs: {} };
    const txids = [coinbase.txid];
    const parsedTransactions = [coinbase];

    // Accumulate coinbase stats
    totalWeight += coinbase.weight;
    for (const input of coinbase.inputs) {
      const scriptType = input.type || 'unknown';
      scriptTypeTally.inputs[scriptType] = (scriptTypeTally.inputs[scriptType] || 0) + 1;
    }
    for (const output of coinbase.outputs) {
      const scriptType = output.type || 'unknown';
      scriptTypeTally.outputs[scriptType] = (scriptTypeTally.outputs[scriptType] || 0) + 1;
    }

    // ===== STEP 9: READ ALL UNDO RECORDS FIRST, THEN PARSE BLK TXS =====
    // Bitcoin Core writes undo records in FORWARD transaction order within each block
    // (same order as the transactions appear in the blk file).
    // We read ALL undo records first to keep the rev cursor consistent, then parse
    // blk txs in a second pass. Using revSize to seek past the undo payload (including
    // the 32-byte checksum) guarantees correct rev cursor alignment even when
    // undoTxCount != txCount-1 (which can happen at block file boundaries).

    const allTxPrevouts = [];
    for (let i = 0; i < undoTxCount; i++) {
      const undoInputCount = Number(revCursor.readVarInt());
      const txPrevouts = [];
      for (let j = 0; j < undoInputCount; j++) {
        const nCode = revCursor.readBase128VarInt();
        const nHeight = Number(nCode / 2n);
        if (nHeight > 0) {
          revCursor.readBase128VarInt(); // discard nVersion
        }
        const valBase128 = revCursor.readBase128VarInt();
        const valueSats = decompressAmount(valBase128);
        const scriptPubkeyHex = decompressScript(revCursor);
        txPrevouts.push({
          value_sats: Number(valueSats),
          script_pubkey_hex: scriptPubkeyHex
        });
      }
      allTxPrevouts.push(txPrevouts);
    }

    // ===== STEP 10: REV CURSOR SEEK =====
    // Use revSize to jump past the undo payload (which includes the 32-byte checksum).
    // revSize = size of undo payload ONLY (does NOT include the checksum).
    // Actual next block in rev = revBlockPayloadStart + revSize + 32 (checksum).
    revCursor.offset = revBlockPayloadStart + revSize + 32;

    // ===== STEP 9b: PARSE NON-COINBASE TXS USING PREVOUTS =====
    for (let i = 1; i < txCount; i++) {
      const txPrevouts = allTxPrevouts[i - 1] || [];
      const tx = Transaction.parseFromCursor(blkCursor, txPrevouts);

      totalFeesSats += tx.fee_sats;
      totalWeight += tx.weight;

      for (const input of tx.inputs) {
        const scriptType = input.type || 'unknown';
        scriptTypeTally.inputs[scriptType] = (scriptTypeTally.inputs[scriptType] || 0) + 1;
      }
      for (const output of tx.outputs) {
        const scriptType = output.type || 'unknown';
        scriptTypeTally.outputs[scriptType] = (scriptTypeTally.outputs[scriptType] || 0) + 1;
      }
      txids.push(tx.txid);
      parsedTransactions.push(tx);
    }


    // ===== STEP 11: FINALIZE BLOCK =====

    // Compute Merkle Root and verify
    const computedMerkleRoot = computeMerkleRoot(txids);
    const merkleRootMatches = computedMerkleRoot === headerData.merkleRoot;

    // Issue 5: merkle root mismatch must produce a structured error and exit 1
    if (!merkleRootMatches) {
      const errJSON = {
        ok: false,
        mode: 'block',
        block_header: {
          version: headerData.version,
          prev_block_hash: headerData.prevBlockHash,
          merkle_root: headerData.merkleRoot,
          merkle_root_valid: false,
          block_hash: blockHash,
          timestamp: headerData.timestamp,
          bits: headerData.bits,
          nonce: headerData.nonce
        },
        error: {
          code: 'INVALID_MERKLE_ROOT',
          message: `Computed merkle root ${computedMerkleRoot} does not match header merkle root ${headerData.merkleRoot} for block ${blockHash}`
        }
      };
      // Write error report to file
      const errPath = `${outDir}/${blockHash}.json`;
      fs.writeFileSync(errPath, JSON.stringify(errJSON, null, 2));
      // Throw so the outer handler can emit error JSON and exit 1
      const err = new Error(errJSON.error.message);
      err.code = errJSON.error.code;
      err.structured = errJSON;
      throw err;
    }

    // Combine script type counts from inputs and outputs
    const scriptTypeSummary = {};
    for (const [scriptType, count] of Object.entries(scriptTypeTally.inputs)) {
      scriptTypeSummary[scriptType] = (scriptTypeSummary[scriptType] || 0) + count;
    }
    for (const [scriptType, count] of Object.entries(scriptTypeTally.outputs)) {
      scriptTypeSummary[scriptType] = (scriptTypeSummary[scriptType] || 0) + count;
    }

    // Structure the output JSON
    const blockJSON = {
      ok: true,
      mode: 'block',
      block_header: {
        version: headerData.version,
        prev_block_hash: headerData.prevBlockHash,
        merkle_root: headerData.merkleRoot,
        merkle_root_valid: true,
        block_hash: blockHash,
        timestamp: headerData.timestamp,
        bits: headerData.bits,
        nonce: headerData.nonce
      },
      tx_count: txCount,
      coinbase: {
        bip34_height: bip34Height,
        coinbase_script_hex: coinbase.inputs[0].scriptSig,
        total_output_sats: Number(coinbase.total_output_sats)
      },
      transactions: parsedTransactions.map(tx => tx.toJSON()),
      block_stats: {
        total_fees_sats: totalFeesSats,
        total_weight: totalWeight,
        avg_fee_rate_sat_vb: totalWeight > 0 ? Number((totalFeesSats / Math.ceil(totalWeight / 4)).toFixed(2)) : 0,
        script_type_summary: scriptTypeSummary
      }
    };

    parsedBlocks.push(blockJSON);

    // Write to file
    const outputPath = `${outDir}/${blockHash}.json`;
    fs.writeFileSync(outputPath, JSON.stringify(blockJSON, null, 2));

    console.log(`✓ Parsed block ${blockHash} (${txCount} tx, ${totalFeesSats} sats fees)`);
  }

  return parsedBlocks;
}

module.exports = { parseBlockFiles };
