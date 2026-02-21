const { BufferCursor } = require('./cursor.js');

/**
 * Decodes an OP_RETURN output and extracts the pushed data.
 * 
 * OP_RETURN outputs have the format: OP_RETURN [push opcodes] [data]
 * This function extracts all pushed data and determines the protocol type.
 * 
 * Push Opcodes:
 * - 0x01-0x4b: Direct push. The opcode value is the number of bytes to read.
 * - 0x4c (OP_PUSHDATA1): Read 1 byte length, then that many bytes.
 * - 0x4d (OP_PUSHDATA2): Read 2 bytes (LE) length, then that many bytes.
 * - 0x4e (OP_PUSHDATA4): Read 4 bytes (LE) length, then that many bytes.
 * 
 * @param {string} scriptPubKeyHex - The scriptPubKey as hex (e.g., "6a..." for OP_RETURN)
 * @returns {Object|null} Object with op_return_data_hex, op_return_data_utf8, op_return_protocol, or null if not OP_RETURN
 */
function decodeOpReturn(scriptPubKeyHex) {
  // Ensure the script starts with 6a (OP_RETURN), otherwise return null
  if (!scriptPubKeyHex.startsWith('6a')) {
    return null;
  }

  // Remove the '6a' prefix and create a BufferCursor from the remaining data
  const remainingHex = scriptPubKeyHex.slice(2);
  const buffer = Buffer.from(remainingHex, 'hex');
  const cursor = new BufferCursor(buffer);

  // Collect all pushed data
  const dataChunks = [];

  while (cursor.offset < cursor.buffer.length) {
    // Read the opcode byte
    const opcode = cursor.readUInt8();

    // Handle various push opcodes
    if (opcode >= 0x01 && opcode <= 0x4b) {
      // Direct push: the opcode value is the length
      const length = opcode;
      const data = cursor.readBytes(length);
      dataChunks.push(data);
    } else if (opcode === 0x4c) {
      // OP_PUSHDATA1: next byte is the length
      const length = cursor.readUInt8();
      const data = cursor.readBytes(length);
      dataChunks.push(data);
    } else if (opcode === 0x4d) {
      // OP_PUSHDATA2: next 2 bytes (LE) are the length
      const length = cursor.readUInt16LE();
      const data = cursor.readBytes(length);
      dataChunks.push(data);
    } else if (opcode === 0x4e) {
      // OP_PUSHDATA4: next 4 bytes (LE) are the length
      const length = cursor.readUInt32LE();
      const data = cursor.readBytes(length);
      dataChunks.push(data);
    } else {
      // Any other opcode: skip it (end of script or other opcodes)
      // For now, we stop processing
      break;
    }
  }

  // Concatenate all data chunks
  const concatenatedData = Buffer.concat(dataChunks);
  const opReturnDataHex = concatenatedData.toString('hex');

  // Try to decode as UTF-8. Use a round-trip check: decode then re-encode and
  // compare byte-for-byte to detect bytes that Node.js silently replaces.
  const decodedStr = concatenatedData.toString('utf8');
  const reEncoded = Buffer.from(decodedStr, 'utf8');
  const opReturnDataUtf8 = reEncoded.equals(concatenatedData) ? decodedStr : null;

  // Determine protocol type based on the data prefix
  let opReturnProtocol = 'unknown';

  if (opReturnDataHex.startsWith('6f6d6e69')) {
    // 'omni' in hex
    opReturnProtocol = 'omni';
  } else if (opReturnDataHex.startsWith('0109f91102')) {
    // OpenTimestamps magic bytes
    opReturnProtocol = 'opentimestamps';
  }

  return {
    op_return_data_hex: opReturnDataHex,
    op_return_data_utf8: opReturnDataUtf8,
    op_return_protocol: opReturnProtocol
  };
}

module.exports = { decodeOpReturn };
