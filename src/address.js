const crypto = require('crypto');
const bs58 = require('bs58').default;
const bech32Lib = require('bech32');

/**
 * Perform double-SHA256 checksum on data.
 * @param {Buffer} data - The data to hash
 * @returns {Buffer} - The first 4 bytes of double-SHA256
 */
function getChecksum(data) {
  const hash1 = crypto.createHash('sha256').update(data).digest();
  const hash2 = crypto.createHash('sha256').update(hash1).digest();
  return hash2.slice(0, 4);
}

/**
 * Encode data to Base58Check format.
 * @param {Buffer} data - The data to encode
 * @returns {string} - Base58Check encoded string
 */
function encodeBase58Check(data) {
  const checksum = getChecksum(data);
  const full = Buffer.concat([data, checksum]);
  return bs58.encode(full);
}

/**
 * Derive an address from a script type and script hex.
 * @param {string} scriptType - The type of script (e.g., 'p2pkh', 'p2wpkh', 'p2tr')
 * @param {string} scriptHex - The hex representation of the script
 * @returns {string|null} - The derived address, or null if unable to derive
 */
function deriveAddress(scriptType, scriptHex) {
  if (!scriptHex || scriptHex.length === 0) {
    return null;
  }

  try {
    const scriptBuffer = Buffer.from(scriptHex, 'hex');

    switch (scriptType) {
      case 'p2pkh':
        // P2PKH: OP_DUP OP_HASH160 <20_bytes> OP_EQUALVERIFY OP_CHECKSIG
        // Format: 76 a9 14 <20_bytes> 88 ac
        if (scriptBuffer.length === 25 && scriptBuffer[0] === 0x76 && scriptBuffer[1] === 0xa9 &&
            scriptBuffer[2] === 0x14 && scriptBuffer[23] === 0x88 && scriptBuffer[24] === 0xac) {
          const hash160 = scriptBuffer.slice(3, 23);
          const versionedData = Buffer.concat([Buffer.from([0x00]), hash160]);
          return encodeBase58Check(versionedData);
        }
        return null;

      case 'p2sh':
        // P2SH: OP_HASH160 <20_bytes> OP_EQUAL
        // Format: a9 14 <20_bytes> 87
        if (scriptBuffer.length === 23 && scriptBuffer[0] === 0xa9 && scriptBuffer[1] === 0x14 &&
            scriptBuffer[22] === 0x87) {
          const hash160 = scriptBuffer.slice(2, 22);
          const versionedData = Buffer.concat([Buffer.from([0x05]), hash160]);
          return encodeBase58Check(versionedData);
        }
        return null;

      case 'p2wpkh':
        // P2WPKH (Pay to Witness Pubkey Hash): OP_0 <20_bytes>
        // Format: 00 14 <20_bytes>
        if (scriptBuffer.length === 22 && scriptBuffer[0] === 0x00 && scriptBuffer[1] === 0x14) {
          const hash160 = scriptBuffer.slice(2, 22);
          const words = bech32Lib.bech32.toWords(hash160);
          words.unshift(0); // version 0
          return bech32Lib.bech32.encode('bc', words);
        }
        return null;

      case 'p2wsh':
        // P2WSH (Pay to Witness Script Hash): OP_0 <32_bytes>
        // Format: 00 20 <32_bytes>
        if (scriptBuffer.length === 34 && scriptBuffer[0] === 0x00 && scriptBuffer[1] === 0x20) {
          const hash256 = scriptBuffer.slice(2, 34);
          const words = bech32Lib.bech32.toWords(hash256);
          words.unshift(0); // version 0
          return bech32Lib.bech32.encode('bc', words);
        }
        return null;

      case 'p2tr':
        // P2TR (Pay to Taproot): OP_1 <32_bytes>
        // Format: 51 20 <32_bytes>
        if (scriptBuffer.length === 34 && scriptBuffer[0] === 0x51 && scriptBuffer[1] === 0x20) {
          const pubkey = scriptBuffer.slice(2, 34);
          const words = bech32Lib.bech32m.toWords(pubkey);
          words.unshift(1); // version 1
          return bech32Lib.bech32m.encode('bc', words);
        }
        return null;

      default:
        return null;
    }
  } catch (e) {
    return null;
  }
}

module.exports = {
  deriveAddress
};
