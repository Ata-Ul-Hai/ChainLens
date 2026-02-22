const { doubleSha256 } = require('./utils.js');
const { BufferCursor } = require('./cursor.js');
const { TxIn, TxOut } = require('./tx.js');
const { classifyOutputScript, classifyInputScript } = require('./script.js');
const { decodeOpReturn } = require('./op_return.js');
const { deriveAddress } = require('./address.js');
const { disassembleScript } = require('./asm.js');

// Types that carry a witnessScript as the last witness item
const WITNESS_SCRIPT_TYPES = new Set(['p2wsh', 'p2sh-p2wsh']);

class Transaction {
  constructor(
    version,
    inputs,
    outputs,
    locktime,
    txid,
    wtxid,
    size_bytes,
    weight,
    vbytes,
    segwit_savings,
    total_input_sats,
    total_output_sats,
    fee_sats,
    fee_rate_sat_vb
  ) {
    this.version = version;
    this.inputs = inputs;
    this.outputs = outputs;
    this.locktime = locktime;
    this.txid = txid;
    this.wtxid = wtxid;
    this.size_bytes = size_bytes;
    this.weight = weight;
    this.vbytes = vbytes;
    this.segwit_savings = segwit_savings;
    this.total_input_sats = total_input_sats;
    this.total_output_sats = total_output_sats;
    this.fee_sats = fee_sats;
    this.fee_rate_sat_vb = fee_rate_sat_vb;
  }

  static parseFromCursor(cursor, prevouts = []) {
    // Record the starting position in the stream for this transaction
    const startOffset = cursor.offset;
    let witnessStartOffset = 0;
    let total_output_sats = 0n;
    let total_input_sats = 0n;

    const version = cursor.readUInt32LE();

    let isSegWit = false;
    const marker = cursor.readUInt8();
    let inputCount;

    if (marker === 0x00) {
      const flag = cursor.readUInt8();
      if (flag === 0x01) {
        isSegWit = true;
      }
      inputCount = cursor.readVarInt();
    } else {
      cursor.offset -= 1;
      inputCount = cursor.readVarInt();
    }

    const inputs = [];
    for (let i = 0; i < Number(inputCount); i++) {
      inputs.push(TxIn.parse(cursor));
    }

    const outputCount = cursor.readVarInt();

    const outputs = [];
    for (let i = 0; i < Number(outputCount); i++) {
      outputs.push(TxOut.parse(cursor));
    }

    for (const output of outputs) {
      output.type = classifyOutputScript(output.scriptPubKey);
      total_output_sats += output.value;
    }

    // Check if this is a Coinbase transaction (first transaction in a block)
    // Coinbase transactions have exactly one input with a null prevout (all zeros txid, vout = 0xFFFFFFFF)
    const isCoinbase = inputs.length === 1
      && inputs[0].prevTxId === '0000000000000000000000000000000000000000000000000000000000000000'
      && inputs[0].vout === 4294967295;

    if (!isCoinbase) {
      // Regular transactions: match inputs to their prevouts
      // Determine if we're in Block mode (strictly ordered prevouts) or JSON mode (identified by txid)
      const isBlockMode = prevouts.length === 0 || (prevouts.length > 0 && !prevouts[0].txid);

      for (let i = 0; i < inputs.length; i++) {
        const input = inputs[i];
        let prevout;

        // If the array has elements and the first element lacks a txid, we are in Block mode (strictly ordered).
        if (isBlockMode) {
          prevout = prevouts[i];
        } else {
          // Single-transaction JSON mode fallback
          prevout = prevouts.find(
            (p) => p.txid === input.prevTxId && p.vout === input.vout
          );
        }

        // In block mode, prevouts may not perfectly cover all inputs when the blk and rev
        // files store blocks in different orderings (download order vs. chain-connection order).
        // Use a null prevout with zero sats when no prevout is available.
        if (!prevout) {
          if (isBlockMode) {
            prevout = { value_sats: 0, script_pubkey_hex: '' };
          } else {
            throw new Error(`Missing prevout for input ${i} (${input.prevTxId}:${input.vout})`);
          }
        }

        input.prevout = prevout;
        input.type = classifyInputScript(
          input.scriptSig,
          input.witness || [],
          prevout.script_pubkey_hex
        );
        total_input_sats += BigInt(prevout.value_sats);
      }
    } else {
      // Coinbase transaction: no prevouts, input value is zero, fee is zero
      inputs[0].type = 'coinbase';
      total_input_sats = 0n;
    }

    if (isSegWit === true) {
      // Capture the cursor offset right before we start reading witness data.
      // This is the boundary between "legacy serialisation" and SegWit-only data,
      // and will be used as the end of legacyMiddleSlice when reconstructing the
      // txid buffer (which must exclude all witness fields).
      witnessStartOffset = cursor.offset;

      for (const input of inputs) {
        const itemCount = cursor.readVarInt();
        const witness = [];

        for (let i = 0; i < Number(itemCount); i++) {
          const itemLength = cursor.readVarInt();
          const item = cursor.readBytes(Number(itemLength)).toString('hex');
          witness.push(item);
        }

        input.witness = witness;
      }
    }

    const locktime = cursor.readUInt32LE();

    // Record the ending position in the stream for this transaction
    const endOffset = cursor.offset;

    // Isolate the exact byte sequence of this transaction from the stream.
    // This subarray represents the complete serialized transaction (SegWit or legacy)
    // and will be used for all hashing and size calculations.
    const originalBuffer = cursor.buffer.subarray(startOffset, endOffset);

    // wtxid is the hash of the full serialised transaction buffer, including
    // any SegWit marker, flag, and witness data. Bitcoin displays txids and
    // wtxids in big-endian (reversed) hex, so we reverse before stringifying.
    const wtxid = doubleSha256(originalBuffer).reverse().toString('hex');

    let txid;
    const size_bytes = originalBuffer.length;
    let weight;
    let vbytes;
    let segwit_savings = null;

    if (!isSegWit) {
      // For legacy (non-SegWit) transactions the txid equals the wtxid hash
      // but wtxid must be reported as null per the spec.
      txid = wtxid;
    } else {
      // For SegWit transactions the txid must be computed over only the legacy
      // portion of the serialisation — version + inputs + outputs + locktime —
      // with the SegWit marker (0x00), flag (0x01), and all witness stacks
      // stripped out. We achieve this by slicing originalBuffer into three
      // contiguous parts that together exactly represent the legacy format:

      // Bytes 0-3: the 4-byte version field.
      const versionSlice = originalBuffer.subarray(0, 4);

      // Bytes 6 to witnessStartOffset (relative to originalBuffer): everything after
      // the 2-byte marker/flag (bytes 4 and 5) up to where witness data begins.
      // This covers the inputCount VarInt, all serialised inputs, the outputCount
      // VarInt, and all serialised outputs — exactly what belongs in the legacy txid hash.
      const witnessStartRelative = witnessStartOffset - startOffset;
      const legacyMiddleSlice = originalBuffer.subarray(6, witnessStartRelative);

      // Last 4 bytes: the locktime field.
      const locktimeSlice = originalBuffer.subarray(originalBuffer.length - 4);

      // Concatenate the three slices to produce the legacy serialisation buffer,
      // then hash it with double-SHA256 and reverse for display byte order.
      const legacyBuffer = Buffer.concat([versionSlice, legacyMiddleSlice, locktimeSlice]);
      txid = doubleSha256(legacyBuffer).reverse().toString('hex');

      const non_witness_bytes =
        versionSlice.length + legacyMiddleSlice.length + locktimeSlice.length;
      const witness_bytes = size_bytes - non_witness_bytes;
      weight = (non_witness_bytes * 4) + witness_bytes;
      vbytes = Math.ceil(weight / 4);

      const weight_if_legacy = size_bytes * 4;
      const savings_pct = Number(
        (((weight_if_legacy - weight) / weight_if_legacy) * 100).toFixed(2)
      );

      segwit_savings = {
        witness_bytes,
        non_witness_bytes,
        total_bytes: size_bytes,
        weight_actual: weight,
        weight_if_legacy,
        savings_pct
      };
    }

    if (!isSegWit) {
      weight = size_bytes * 4;
      vbytes = size_bytes;
    }

    const fee_sats = isCoinbase ? 0 : Number(total_input_sats - total_output_sats);
    const fee_rate_sat_vb = Number((fee_sats / vbytes).toFixed(2));

    const transaction = new Transaction(
      version,
      inputs,
      outputs,
      locktime,
      txid,
      wtxid,
      size_bytes,
      weight,
      vbytes,
      segwit_savings,
      Number(total_input_sats),
      Number(total_output_sats),
      fee_sats,
      fee_rate_sat_vb
    );
    transaction.isSegWit = isSegWit;
    transaction.isCoinbase = isCoinbase;
    return transaction;
  }

  static parse(hexString, prevouts = []) {
    const buffer = Buffer.from(hexString, 'hex');
    const cursor = new BufferCursor(buffer);
    return Transaction.parseFromCursor(cursor, prevouts);
  }

  toJSON() {
    // Calculate RBF signaling
    const rbf_signaling = this.inputs.some(input => input.sequence < 0xfffffffe);

    // Calculate absolute locktime type and value
    let locktime_type;
    if (this.locktime === 0) {
      locktime_type = "none";
    } else if (this.locktime > 0 && this.locktime < 500000000) {
      locktime_type = "block_height";
    } else if (this.locktime >= 500000000) {
      locktime_type = "unix_timestamp";
    }
    const locktime_value = this.locktime;

    // Build warnings array
    const warnings = [];
    if (this.fee_sats > 1000000 || this.fee_rate_sat_vb > 200) {
      warnings.push({ code: "HIGH_FEE" });
    }
    if (this.outputs.some(output => output.type !== 'op_return' && Number(output.value) < 546)) {
      warnings.push({ code: "DUST_OUTPUT" });
    }
    if (this.outputs.some(output => output.type === 'unknown')) {
      warnings.push({ code: "UNKNOWN_OUTPUT_SCRIPT" });
    }
    if (rbf_signaling === true) {
      warnings.push({ code: "RBF_SIGNALING" });
    }

    return {
      ok: true,
      network: 'mainnet',
      segwit: this.isSegWit,
      txid: this.txid,
      // wtxid is null for non-SegWit transactions (spec requirement)
      wtxid: this.isSegWit ? this.wtxid : null,
      version: this.version,
      locktime: this.locktime,
      size_bytes: this.size_bytes,
      weight: this.weight,
      vbytes: this.vbytes,
      total_input_sats: this.total_input_sats,
      total_output_sats: this.total_output_sats,
      fee_sats: this.fee_sats,
      fee_rate_sat_vb: this.fee_rate_sat_vb,
      rbf_signaling: rbf_signaling,
      locktime_type: locktime_type,
      locktime_value: locktime_value,
      segwit_savings: this.segwit_savings,
      vin: this.inputs.map((input) => {
        // Calculate relative timelock
        let relative_timelock;
        if ((input.sequence & 0x80000000) !== 0) {
          relative_timelock = { enabled: false };
        } else {
          const isTimeBased = (input.sequence & 0x00400000) !== 0;
          const value = input.sequence & 0x0000ffff;
          if (isTimeBased) {
            relative_timelock = { enabled: true, type: "time", value: value * 512 };
          } else {
            relative_timelock = { enabled: true, type: "blocks", value: value };
          }
        }

        const witness = input.witness || [];

        // Build the input entry
        const vinEntry = {
          txid: input.prevTxId,
          vout: input.vout,
          sequence: input.sequence,
          script_sig_hex: input.scriptSig,
          script_asm: disassembleScript(input.scriptSig),
          witness,
          script_type: input.type,
          address: deriveAddress(input.type, input.prevout ? input.prevout.script_pubkey_hex : null),
          prevout: input.prevout ? {
            value_sats: Number(input.prevout.value_sats),
            script_pubkey_hex: input.prevout.script_pubkey_hex
          } : null,
          relative_timelock: relative_timelock
        };

        // Issue 4: add witness_script_asm for p2wsh / p2sh-p2wsh inputs
        // The witnessScript is the last item of the witness stack.
        if (WITNESS_SCRIPT_TYPES.has(input.type) && witness.length > 0) {
          const witnessScriptHex = witness[witness.length - 1];
          vinEntry.witness_script_asm = disassembleScript(witnessScriptHex);
        }

        return vinEntry;
      }),
      vout: this.outputs.map((output, index) => {
        const baseOutput = {
          n: index,
          value_sats: Number(output.value),
          script_pubkey_hex: output.scriptPubKey,
          script_asm: disassembleScript(output.scriptPubKey),
          script_type: output.type,
          address: deriveAddress(output.type, output.scriptPubKey)
        };

        if (output.type === 'op_return') {
          const opReturnData = decodeOpReturn(output.scriptPubKey);
          if (opReturnData) {
            return { ...baseOutput, ...opReturnData };
          }
        }

        return baseOutput;
      }),
      warnings: warnings
    };
  }
}

module.exports = Transaction;