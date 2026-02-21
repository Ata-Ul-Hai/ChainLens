class BufferCursor {
  constructor(buffer) {
    this.buffer = buffer;
    this.offset = 0;
  }

  readUInt8() {
    const value = this.buffer.readUInt8(this.offset);
    this.offset += 1;
    return value;
  }

  readUInt16LE() {
    const value = this.buffer.readUInt16LE(this.offset);
    this.offset += 2;
    return value;
  }

  readUInt32LE() {
    const value = this.buffer.readUInt32LE(this.offset);
    this.offset += 4;
    return value;
  }

  readBigUInt64LE() {
    const value = this.buffer.readBigUInt64LE(this.offset);
    this.offset += 8;
    return value;
  }

  readBytes(n) {
    const slice = this.buffer.slice(this.offset, this.offset + n);
    this.offset += n;
    return slice;
  }

  readVarInt() {
    const firstByte = this.readUInt8();
    
    if (firstByte < 0xfd) {
      return BigInt(firstByte);
    } else if (firstByte === 0xfd) {
      return BigInt(this.readUInt16LE());
    } else if (firstByte === 0xfe) {
      return BigInt(this.readUInt32LE());
    } else { // firstByte === 0xff
      return this.readBigUInt64LE();
    }
  }

  /**
   * Reads a Base128 variable-length integer used in Bitcoin Core's undo files.
   * 
   * IMPORTANT: This is NOT the standard Bitcoin CompactSize (VarInt) format.
   * This is a different encoding scheme used specifically for Bitcoin Core's
   * internal undo file compression. It uses a Base128 continuation-bit scheme
   * where each byte stores 7 bits of the value and uses the high bit (0x80)
   * as a continuation flag.
   * 
   * Algorithm:
   * - Each byte contributes 7 bits to the result (bits 0-6)
   * - Bit 7 (0x80) is the continuation bit:
   *   - If set (1): there are more bytes AND increment the final value by 1
   *   - If clear (0): this is the last byte
   * - Bytes are read in big-endian order (most significant bits first)
   * 
   * @returns {BigInt} The decoded integer value
   */
  readBase128VarInt() {
    // Initialize accumulator as BigInt to handle large values
    let n = 0n;

    while (true) {
      // Read the next byte from the stream
      const byte = this.readUInt8();

      // Shift accumulated value left by 7 bits and OR in the lower 7 bits of this byte.
      // This builds the number 7 bits at a time (Base128 encoding).
      n = (n << 7n) | BigInt(byte & 0x7F);

      // Check the continuation bit (bit 7, mask 0x80).
      // If the continuation bit is set, there are more bytes to read AND we must
      // increment the accumulated value by 1 (this is part of the compression scheme).
      if (byte & 0x80) {
        n ++;
      } else {
        // Continuation bit is 0: this is the last byte, stop reading and return the value.
        break;
      }
    }

    return n;
  }
}

module.exports = { BufferCursor };