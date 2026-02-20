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
    const normalized = typeof scriptSigHex === 'string' ? scriptSigHex.toLowerCase() : '';

    if (normalized.length === 44 && normalized.startsWith('160014')) {
      return 'p2sh-p2wpkh';
    }

    if (normalized.length === 70 && normalized.startsWith('220020')) {
      return 'p2sh-p2wsh';
    }

    return 'unknown';
  }

  return 'unknown';
}

module.exports = { classifyOutputScript, classifyInputScript };
