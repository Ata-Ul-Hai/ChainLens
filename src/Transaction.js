const { doubleSha256 } = require('./utils.js');
const { BufferCursor } = require('./cursor.js');
const { TxIn, TxOut } = require('./tx.js');
const { classifyOutputScript, classifyInputScript } = require('./script.js');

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

  static parse(hexString, prevouts = []) {
    const originalBuffer = Buffer.from(hexString, 'hex');
    // Use a copy for parsing so in-place mutations (e.g., prevTxId reversal)
    // do not alter the original bytes used for hashing.
    const cursor = new BufferCursor(Buffer.from(originalBuffer));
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

    for (const input of inputs) {
      const prevout = prevouts.find(
        (p) => p.txid === input.prevTxId && p.vout === input.vout
      );

      if (!prevout) {
        throw new Error(`Missing prevout for input ${input.prevTxId}:${input.vout}`);
      }

      input.prevout = prevout;
      input.type = classifyInputScript(
        input.scriptSig,
        input.witness || [],
        prevout.script_pubkey_hex
      );
      total_input_sats += BigInt(prevout.value_sats);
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
      // For legacy (non-SegWit) transactions the txid and wtxid are identical
      // because there is no witness data: the full buffer IS the legacy format.
      txid = wtxid;
    } else {
      // For SegWit transactions the txid must be computed over only the legacy
      // portion of the serialisation — version + inputs + outputs + locktime —
      // with the SegWit marker (0x00), flag (0x01), and all witness stacks
      // stripped out. We achieve this by slicing originalBuffer into three
      // contiguous parts that together exactly represent the legacy format:

      // Bytes 0-3: the 4-byte version field.
      const versionSlice = originalBuffer.subarray(0, 4);

      // Bytes 6 to witnessStartOffset: everything after the 2-byte marker/flag
      // (bytes 4 and 5) up to where witness data begins. This covers the
      // inputCount VarInt, all serialised inputs, the outputCount VarInt, and
      // all serialised outputs — exactly what belongs in the legacy txid hash.
      const legacyMiddleSlice = originalBuffer.subarray(6, witnessStartOffset);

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

    const fee_sats = Number(total_input_sats - total_output_sats);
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
    return transaction;
  }

  toJSON() {
    return {
      txid: this.txid,
      wtxid: this.wtxid,
      version: this.version,
      is_segwit: this.isSegWit,
      size_bytes: this.size_bytes,
      weight: this.weight,
      vbytes: this.vbytes,
      locktime: this.locktime,
      fee_sats: this.fee_sats,
      fee_rate_sat_vb: this.fee_rate_sat_vb,
      total_input_sats: this.total_input_sats,
      total_output_sats: this.total_output_sats,
      inputs: this.inputs.map((input) => ({
        prev_txid: input.prevTxId,
        vout: input.vout,
        script_sig: input.scriptSig,
        sequence: input.sequence,
        type: input.type,
        witness: input.witness || null
      })),
      outputs: this.outputs.map((output) => ({
        value: Number(output.value),
        script_pubkey: output.scriptPubKey,
        type: output.type
      })),
      segwit_savings: this.segwit_savings
    };
  }
}

module.exports = Transaction;

// Manual Test: JSON Output & Script Classification
try {
    const rawTx = "020000000001015694c03bda00a012a9792e3fc15d7870bd9d6e46d8934335ddc80ed25a74e5bd0100000000ffffffff020100000000000000225120a1eb9e8fc55fcb57351662a5b678c2901a8ef15bb9910d54f5c2f0f4a8eb2c1e812d090000000000160014a6e8df81b7a2d6995079a83ebbd663cf81b9533c024730440220267c7e0f2f360ba589f81d58eb0b100bb615024b4c71ef6d02a900350ec7f1b702204c3e6dc9a2e6f42b325d7429188d447f525547e112cbffcc5bd3dc8fc5c735230121029e0617300407a90b4d4400e23da671a5af0322b79361a49cde0b6a2eb6d629a800000000";
    
    const mockPrevouts = [
      {
        "txid": "bde5745ad20ec8dd354393d8466e9dbd70785dc13f2e79a912a000da3bc09456",
        "vout": 1,
        "value_sats": 20000000, 
        "script_pubkey_hex": "00140123456789abcdef0123456789abcdef01234567"
      }
    ];

    const tx = Transaction.parse(rawTx, mockPrevouts);
    const jsonOutput = tx.toJSON();

    if (jsonOutput.inputs[0].type && jsonOutput.outputs[0].type) {
        console.log("SUCCESS: Scripts classified and JSON formatted.");
        console.log(JSON.stringify(jsonOutput, null, 2));
    } else {
        console.error("FAIL: Missing script classifications in output.");
    }
} catch (e) {
    console.error("FAIL: Exception thrown:", e.message);
}