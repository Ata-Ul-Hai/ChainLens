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
}

module.exports = { BufferCursor };