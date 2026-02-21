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
        const bytes = cursor.readBytes(20);
        return '76a914' + bytes.toString('hex') + '88ac';
    }
    if (nSize === 1) {
        const bytes = cursor.readBytes(20);
        return 'a914' + bytes.toString('hex') + '87';
    }
    if (nSize === 2 || nSize === 3) {
        const bytes = cursor.readBytes(32);
        const prefix = nSize === 2 ? '02' : '03';
        return '21' + prefix + bytes.toString('hex') + 'ac';
    }
    if (nSize === 4 || nSize === 5) {
        // Bitcoin Core only stores the 32-byte X coordinate for uncompressed P2PK.
        const bytes = cursor.readBytes(32);
        return 'unknown_p2pk_' + bytes.toString('hex');
    }
    if (nSize >= 6) {
        const bytes = cursor.readBytes(nSize - 6);
        return bytes.toString('hex');
    }
    return '';
}

module.exports = { decompressAmount, decompressScript };