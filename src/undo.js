// src/undo.js
function decompressAmount(x) {
    if (x === 0n) return 0n;
    x = x - 1n;
    const e = Number(x % 10n);
    x = x / 10n;

    let n = 0n;
    if (e < 9) {
        const d = Number(x % 9n) + 1;
        x = x / 9n;
        n = x * 10n + BigInt(d);
    } else {
        n = x + 1n;
    }
    return n * (10n ** BigInt(e));
}

function decompressScript(cursor) {
    const nSize = Number(cursor.readBase128VarInt());
    if (nSize === 0) {
        // P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
        const bytes = cursor.readBytes(20);
        return '76a914' + bytes.toString('hex') + '88ac';
    }
    if (nSize === 1) {
        // P2SH: OP_HASH160 <20 bytes> OP_EQUAL
        const bytes = cursor.readBytes(20);
        return 'a914' + bytes.toString('hex') + '87';
    }
    if (nSize === 2 || nSize === 3) {
        // Compressed P2PK pubkey: Bitcoin Core stores 32-byte X coordinate.
        // Prefix byte is 0x02 (nSize==2) or 0x03 (nSize==3).
        // Full compressed pubkey = prefix + 32 bytes (33 bytes total).
        // Script: OP_PUSHBYTES_33 <33-byte pubkey> OP_CHECKSIG  →  21 <pubkey> ac
        const xCoord = cursor.readBytes(32);
        const prefix = nSize === 2 ? '02' : '03';
        return '21' + prefix + xCoord.toString('hex') + 'ac';
    }
    if (nSize === 4 || nSize === 5) {
        // Uncompressed P2PK pubkey: Bitcoin Core stores only the 32-byte X coordinate.
        // The even/odd parity of Y is encoded in nSize (4 → even Y, 5 → odd Y).
        // We cannot recover Y without EC math, so we reconstruct the compressed form
        // with the matching parity prefix instead (safe for classification purposes).
        // Script: OP_PUSHBYTES_33 <compressed pubkey> OP_CHECKSIG
        const xCoord = cursor.readBytes(32);
        const prefix = nSize === 4 ? '02' : '03';
        return '21' + prefix + xCoord.toString('hex') + 'ac';
    }
    if (nSize >= 6) {
        // Raw script: (nSize - 6) bytes follow
        const bytes = cursor.readBytes(nSize - 6);
        return bytes.toString('hex');
    }
    return '';
}

module.exports = { decompressAmount, decompressScript };