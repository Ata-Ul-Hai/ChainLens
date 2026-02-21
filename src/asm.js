const { BufferCursor } = require('./cursor.js');

// Opcode mapping
const OPCODES = {
  0x00: 'OP_0',
  0x4f: 'OP_1NEGATE',
  0x51: 'OP_1',
  0x52: 'OP_2',
  0x53: 'OP_3',
  0x54: 'OP_4',
  0x55: 'OP_5',
  0x56: 'OP_6',
  0x57: 'OP_7',
  0x58: 'OP_8',
  0x59: 'OP_9',
  0x5a: 'OP_10',
  0x5b: 'OP_11',
  0x5c: 'OP_12',
  0x5d: 'OP_13',
  0x5e: 'OP_14',
  0x5f: 'OP_15',
  0x60: 'OP_16',
  0x61: 'OP_NOP',
  0x62: 'OP_VER',
  0x63: 'OP_IF',
  0x64: 'OP_NOTIF',
  0x65: 'OP_VERIF',
  0x66: 'OP_VERNOTIF',
  0x67: 'OP_ELSE',
  0x68: 'OP_ENDIF',
  0x69: 'OP_VERIFY',
  0x6a: 'OP_RETURN',
  0x6b: 'OP_TOALTSTACK',
  0x6c: 'OP_FROMALTSTACK',
  0x6d: 'OP_IFDUP',
  0x6e: 'OP_DEPTH',
  0x6f: 'OP_DROP',
  0x76: 'OP_DUP',
  0x77: 'OP_NIP',
  0x78: 'OP_OVER',
  0x79: 'OP_PICK',
  0x7a: 'OP_ROLL',
  0x7b: 'OP_ROT',
  0x7c: 'OP_SWAP',
  0x7d: 'OP_TUCK',
  0x7e: 'OP_CAT',
  0x7f: 'OP_SUBSTR',
  0x80: 'OP_LEFT',
  0x81: 'OP_RIGHT',
  0x82: 'OP_SIZE',
  0x83: 'OP_INVERT',
  0x84: 'OP_AND',
  0x85: 'OP_OR',
  0x86: 'OP_XOR',
  0x87: 'OP_EQUAL',
  0x88: 'OP_EQUALVERIFY',
  0x8a: 'OP_RESERVED1',
  0x8b: 'OP_RESERVED2',
  0x8d: 'OP_1ADD',
  0x8e: 'OP_1SUB',
  0x8f: 'OP_2MUL',
  0x90: 'OP_2DIV',
  0x91: 'OP_NEGATE',
  0x92: 'OP_ABS',
  0x93: 'OP_NOT',
  0x94: 'OP_0NOTEQUAL',
  0x95: 'OP_ADD',
  0x96: 'OP_SUB',
  0x97: 'OP_MUL',
  0x98: 'OP_DIV',
  0x99: 'OP_MOD',
  0x9a: 'OP_LSHIFT',
  0x9b: 'OP_RSHIFT',
  0x9c: 'OP_BOOLAND',
  0x9d: 'OP_BOOLOR',
  0x9e: 'OP_NUMEQUAL',
  0x9f: 'OP_NUMEQUALVERIFY',
  0xa0: 'OP_NUMNOTEQUAL',
  0xa1: 'OP_LESSTHAN',
  0xa2: 'OP_GREATERTHAN',
  0xa3: 'OP_LESSTHANOREQUAL',
  0xa4: 'OP_GREATERTHANOREQUAL',
  0xa5: 'OP_MIN',
  0xa6: 'OP_MAX',
  0xa7: 'OP_WITHIN',
  0xa8: 'OP_RIPEMD160',
  0xa9: 'OP_HASH160',
  0xaa: 'OP_HASH256',
  0xab: 'OP_CODESEPARATOR',
  0xac: 'OP_CHECKSIG',
  0xad: 'OP_CHECKSIGVERIFY',
  0xae: 'OP_CHECKMULTISIG',
  0xaf: 'OP_CHECKMULTISIGVERIFY',
  0xb0: 'OP_NOP1',
  0xb1: 'OP_CHECKLOCKTIMEVERIFY',
  0xb2: 'OP_CHECKSEQUENCEVERIFY',
  0xb3: 'OP_NOP4',
  0xb4: 'OP_NOP5',
  0xb5: 'OP_NOP6',
  0xb6: 'OP_NOP7',
  0xb7: 'OP_NOP8',
  0xb8: 'OP_NOP9',
  0xb9: 'OP_NOP10',
  0xfa: 'OP_INTERNAL_ACTIVATING_ELEMENT',
  0xfb: 'OP_RESERVED',
  0xfc: 'OP_RESERVED',
  0xfd: 'OP_RESERVED',
  0xfe: 'OP_RESERVED',
  0xff: 'OP_RESERVED'
};

/**
 * Disassemble a Bitcoin script hex into human-readable assembly format.
 * @param {string} scriptHex - The hex representation of the script
 * @returns {string} - The disassembled script in assembly format
 */
function disassembleScript(scriptHex) {
  if (!scriptHex || scriptHex.length === 0) {
    return "";
  }

  try {
    const buffer = Buffer.from(scriptHex, 'hex');
    const cursor = new BufferCursor(buffer);
    const parts = [];

    while (cursor.offset < buffer.length) {
      const opcode = cursor.readUInt8();

      // Direct data push (0x01 to 0x4b)
      if (opcode >= 0x01 && opcode <= 0x4b) {
        const length = opcode;
        const data = cursor.readBytes(length);
        parts.push(`OP_PUSHBYTES_${length} ${data.toString('hex')}`);
      }
      // OP_PUSHDATA1 (0x4c)
      else if (opcode === 0x4c) {
        const length = cursor.readUInt8();
        const data = cursor.readBytes(length);
        parts.push(`OP_PUSHDATA1 ${data.toString('hex')}`);
      }
      // OP_PUSHDATA2 (0x4d)
      else if (opcode === 0x4d) {
        const length = cursor.readUInt16LE();
        const data = cursor.readBytes(length);
        parts.push(`OP_PUSHDATA2 ${data.toString('hex')}`);
      }
      // OP_PUSHDATA4 (0x4e)
      else if (opcode === 0x4e) {
        const length = cursor.readUInt32LE();
        const data = cursor.readBytes(length);
        parts.push(`OP_PUSHDATA4 ${data.toString('hex')}`);
      }
      // Known opcode
      else if (OPCODES[opcode]) {
        parts.push(OPCODES[opcode]);
      }
      // Unknown opcode
      else {
        parts.push(`OP_UNKNOWN_${opcode.toString(16).padStart(2, '0').toUpperCase()}`);
      }
    }

    return parts.join(' ').trim();
  } catch (e) {
    return "";
  }
}

module.exports = {
  disassembleScript
};
