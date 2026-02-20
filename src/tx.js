const { BufferCursor } = require('./cursor.js');
class TxIn {
  constructor(prevTxId, vout, scriptSig, sequence) {
    this.prevTxId = prevTxId;
    this.vout = vout;
    this.scriptSig = scriptSig;
    this.sequence = sequence;
  }

  static parse(cursor) {
    // Read 32 bytes for prevTxId, reverse it, convert to hex
    const txidBuffer = cursor.readBytes(32);
    // Mathematically isolate the memory to prevent in-place mutation
    const prevTxIdBuf = Buffer.alloc(32);
    txidBuffer.copy(prevTxIdBuf);
    const prevTxId = prevTxIdBuf.reverse().toString('hex');

    // Read 4 bytes (UInt32LE) for vout
    const vout = cursor.readUInt32LE();

    // Read VarInt for scriptSigSize
    const scriptSigSize = cursor.readVarInt();

    // Read scriptSigSize bytes for scriptSig, convert to hex
    const scriptSigBuffer = cursor.readBytes(Number(scriptSigSize));
    const scriptSig = scriptSigBuffer.toString('hex');

    // Read 4 bytes (UInt32LE) for sequence
    const sequence = cursor.readUInt32LE();

    return new TxIn(prevTxId, vout, scriptSig, sequence);
  }
}

class TxOut {
  constructor(value, scriptPubKey) {
    this.value = value;
    this.scriptPubKey = scriptPubKey;
  }

  static parse(cursor) {
    // Read 8 bytes (BigUInt64LE) for value
    const value = cursor.readBigUInt64LE();

    // Read VarInt for scriptPubKeySize
    const scriptPubKeySize = cursor.readVarInt();

    // Read scriptPubKeySize bytes for scriptPubKey, convert to hex
    const scriptPubKeyBuffer = cursor.readBytes(Number(scriptPubKeySize));
    const scriptPubKey = scriptPubKeyBuffer.toString('hex');

    return new TxOut(value, scriptPubKey);
  }
}

module.exports = { TxIn, TxOut };