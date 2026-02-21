/**
 * Decodes the block height from a coinbase transaction's scriptSig according to BIP34.
 * 
 * BIP34 mandates that the coinbase scriptSig must start with a push of the block height
 * as a little-endian serialized integer.
 * 
 * @param {string} scriptSigHex - The hex-encoded scriptSig from a coinbase input
 * @returns {number} The block height
 */
function decodeBip34Height(scriptSigHex) {
  // Convert hex string to Buffer
  const buffer = Buffer.from(scriptSigHex, 'hex');

  // Read the first byte: this is the push_size (number of bytes encoding the height)
  const push_size = buffer[0];

  // Slice the next push_size bytes: these represent the height in little-endian
  const heightBytes = buffer.slice(1, 1 + push_size);

  // Reverse the bytes to convert from little-endian to big-endian for parsing
  const reversedBytes = Buffer.from(heightBytes).reverse();

  // Convert to integer
  const height = parseInt(reversedBytes.toString('hex'), 16);

  return height;
}

module.exports = { decodeBip34Height };
