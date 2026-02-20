const fs = require('fs');
const zlib = require('zlib');
const { BufferCursor } = require('./src/cursor.js');
const { xorDecode } = require('./src/xor.js');
const Block = require('./src/block.js');

(async () => {
  try {
    // Read the compressed block file
    const compressedBuffer = fs.readFileSync('fixtures/blocks/blk04330.dat.gz');

    // Decompress it into memory
    const decompressedBuffer = zlib.gunzipSync(compressedBuffer);

    // Read the XOR key
    const xorKey = fs.readFileSync('fixtures/blocks/xor.dat');

    // XOR decode the decompressed buffer
    const decodedBuffer = xorDecode(decompressedBuffer, xorKey);

    // Slice the first 100 bytes
    const slicedBuffer = decodedBuffer.slice(0, 100);

    // Wrap in a BufferCursor
    const cursor = new BufferCursor(slicedBuffer);

    // Parse the block header
    const result = Block.parseHeader(cursor);

    // Log the result
    console.log(JSON.stringify(result, null, 2));

    // Log the final cursor offset
    console.log('Final Cursor Offset:', cursor.offset);
  } catch (error) {
    console.error('Error:', error.message);
    process.exit(1);
  }
})();
