/**
 * XOR decodes a buffer using a repeating key.
 * 
 * @param {Buffer} buffer - The buffer to decode
 * @param {Buffer} key - The XOR key
 * @returns {Buffer} The decoded buffer
 */
function xorDecode(buffer, key) {
  const decoded = Buffer.alloc(buffer.length);
  
  for (let i = 0; i < buffer.length; i++) {
    decoded[i] = buffer[i] ^ key[i % key.length];
  }
  
  return decoded;
}

module.exports = { xorDecode };
