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
    
    // ===== STEP 9: NON-COINBASE TX LOOP =====
    
    for (let i = 1; i < txCount; i++) {
      // ===== STEP 9a: READ UNDO INPUT COUNT =====
      
      // Standard CompactSize VarInt (NOT Base128)
      const undoInputCount = Number(revCursor.readVarInt());
      
      // ===== STEP 9b: INITIALIZE PREVOUT ARRAY =====
      
      const txPrevouts = [];
      
      // ===== STEP 9c: UNDO INPUT LOOP =====
      
      for (let j = 0; j < undoInputCount; j++) {
        // ===== STEP 9c-i: READ nCode (Base128) AND CONDITIONAL nVersion =====
        // nCode encodes the spending height and coinbase status: nHeight * 2 + fCoinBase
        const nCode = revCursor.readBase128VarInt();
        const nHeight = Number(nCode / 2n);

        // If the output being spent was created in a previous block (height > 0),
        // Bitcoin Core conditionally serializes the original transaction version. 
        // We must consume and discard it to maintain alignment.
        if (nHeight > 0) {
            revCursor.readBase128VarInt(); 
        }
        
        // ===== STEP 9c-ii: READ COMPRESSED AMOUNT (Base128) =====
        const valBase128 = revCursor.readBase128VarInt();
        
        // ===== STEP 9c-iii: DECOMPRESS AMOUNT =====
        const valueSats = decompressAmount(valBase128);
        
        // ===== STEP 9c-iv: DECOMPRESS SCRIPT =====
        const scriptPubkeyHex = decompressScript(revCursor);
        
        // ===== STEP 9c-v: PUSH TO PREVOUT ARRAY =====
        txPrevouts.push({
          value_sats: Number(valueSats),
          script_pubkey_hex: scriptPubkeyHex
        });
      }
      
      // ===== STEP 9d: PARSE TRANSACTION =====
      
      const tx = Transaction.parseFromCursor(blkCursor, txPrevouts);
      
      // ===== STEP 9e: ACCUMULATE BLOCK STATS =====
      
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
    
    // ===== STEP 10: REV CHECKSUM =====
    
    // Read and discard the 32-byte checksum to realign the REV stream
    // This MUST happen immediately after all non-coinbase undo records, before the next block
    revCursor.readBytes(32);
    
    // ===== STEP 11: FINALIZE BLOCK =====
    
    // Compute Merkle Root and verify
    const computedMerkleRoot = computeMerkleRoot(txids);
    const merkleRootMatches = computedMerkleRoot === headerData.merkleRoot;
    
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
      ok: merkleRootMatches,
      mode: 'block',
      block_header: {
        version: headerData.version,
        prev_block_hash: headerData.prevBlockHash,
        merkle_root: headerData.merkleRoot,
        merkle_root_valid: merkleRootMatches,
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
      transactions: parsedTransactions.slice(1).map(tx => tx.toJSON()),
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
