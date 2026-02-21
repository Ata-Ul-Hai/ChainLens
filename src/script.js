function classifyOutputScript(scriptHex) {
  if (typeof scriptHex !== 'string') {
    return 'unknown';
  }

  const normalized = scriptHex.toLowerCase();
  const length = normalized.length;

  if (length === 50 && normalized.startsWith('76a914') && normalized.endsWith('88ac')) {
    return 'p2pkh';
  }

  if (length === 46 && normalized.startsWith('a914') && normalized.endsWith('87')) {
    return 'p2sh';
  }

  if (length === 44 && normalized.startsWith('0014')) {
    return 'p2wpkh';
  }

  if (length === 68 && normalized.startsWith('0020')) {
    return 'p2wsh';
  }

  if (length === 68 && normalized.startsWith('5120')) {
    return 'p2tr';
  }

  if (normalized.startsWith('6a')) {
    return 'op_return';
  }

  return 'unknown';
}

/**
 * Parse a scriptSig hex string and return the hex of the last pushed data item.
 * This is used to extract the redeemScript from a P2SH scriptSig.
 */
function extractLastPush(scriptSigHex) {
  if (typeof scriptSigHex !== 'string' || scriptSigHex.length === 0) return null;
  try {
    const buf = Buffer.from(scriptSigHex, 'hex');
    let lastPush = null;
    let i = 0;
    while (i < buf.length) {
      const op = buf[i++];
      let dataLen = 0;
      if (op >= 0x01 && op <= 0x4b) {
        dataLen = op;
      } else if (op === 0x4c) {
        if (i >= buf.length) break;
        dataLen = buf[i++];
      } else if (op === 0x4d) {
        if (i + 1 >= buf.length) break;
        dataLen = buf[i] | (buf[i + 1] << 8);
        i += 2;
      } else if (op === 0x4e) {
        if (i + 3 >= buf.length) break;
        dataLen = buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24);
        i += 4;
      } else {
        // Non-push opcode — not expected in a P2SH scriptSig but skip it
        continue;
      }
      if (i + dataLen > buf.length) break;
      lastPush = buf.slice(i, i + dataLen).toString('hex');
      i += dataLen;
    }
    return lastPush;
  } catch {
    return null;
  }
}

function classifyInputScript(scriptSigHex, witnessArray, prevoutScriptPubKeyHex) {
  const baseType = classifyOutputScript(prevoutScriptPubKeyHex);

  if (baseType === 'p2pkh') {
    return 'p2pkh';
  }

  if (baseType === 'p2wpkh') {
    return 'p2wpkh';
  }

  if (baseType === 'p2wsh') {
    return 'p2wsh';
  }

  if (baseType === 'p2tr') {
    if (Array.isArray(witnessArray) && witnessArray.length === 1) {
      return 'p2tr_keypath';
    }
    return 'p2tr_scriptpath';
  }

  if (baseType === 'p2sh') {
    // Parse the redeemScript from the last push in scriptSig, then classify it.
    const redeemScript = extractLastPush(scriptSigHex);
    if (redeemScript) {
      const len = redeemScript.length;
      // P2SH-P2WPKH redeemScript: OP_0 <20-byte push>  →  "0014<40 hex chars>"
      if (len === 44 && redeemScript.startsWith('0014')) {
        return 'p2sh-p2wpkh';
      }
      // P2SH-P2WSH redeemScript: OP_0 <32-byte push>   →  "0020<64 hex chars>"
      if (len === 68 && redeemScript.startsWith('0020')) {
        return 'p2sh-p2wsh';
      }
    }
    return 'unknown';
  }

  return 'unknown';
}

module.exports = { classifyOutputScript, classifyInputScript };
