const elements = {
  rawTx: document.getElementById('rawTx'),
  prevouts: document.getElementById('prevouts'),
  fixtureJson: document.getElementById('fixtureJson'),
  rawInputs: document.getElementById('rawInputs'),
  fixtureInputs: document.getElementById('fixtureInputs'),
  rawModeBtn: document.getElementById('rawModeBtn'),
  fixtureModeBtn: document.getElementById('fixtureModeBtn'),
  analyzeButton: document.getElementById('analyzeButton'),
  analyzeBlockButton: document.getElementById('analyzeBlockButton'),
  errorMessage: document.getElementById('errorMessage'),
  results: document.getElementById('results'),
  txid: document.getElementById('txid'),
  feeSats: document.getElementById('feeSats'),
  feeRate: document.getElementById('feeRate'),
  weight: document.getElementById('weight'),
  vbytes: document.getElementById('vbytes'),
  vinList: document.getElementById('vinList'),
  voutList: document.getElementById('voutList'),
  segwitDetails: document.getElementById('segwitDetails'),
  timelockDetails: document.getElementById('timelockDetails'),
  warningDetails: document.getElementById('warningDetails'),
  txModeBtn: document.getElementById('txModeBtn'),
  blockModeBtn: document.getElementById('blockModeBtn'),
  txForm: document.getElementById('txForm'),
  blockForm: document.getElementById('blockForm'),
  blkFile: document.getElementById('blkFile'),
  revFile: document.getElementById('revFile'),
  xorFile: document.getElementById('xorFile'),
  blockOverview: document.getElementById('blockOverview'),
  blockTxCount: document.getElementById('blockTxCount'),
  blockTotalFees: document.getElementById('blockTotalFees'),
  blockTotalWeight: document.getElementById('blockTotalWeight'),
  blockAvgFeeRate: document.getElementById('blockAvgFeeRate'),
  blockTransactions: document.getElementById('blockTransactions'),
  blockTxList: document.getElementById('blockTxList'),
  storyView: document.getElementById('storyView')
};

// Track which sub-mode is active for the tx form
let txInputMode = 'raw'; // 'raw' or 'fixture'

elements.results.classList.add('results-container');

function setError(message) {
  if (!message) {
    elements.errorMessage.classList.add('hidden');
    elements.errorMessage.textContent = '';
    return;
  }
  elements.errorMessage.textContent = message;
  elements.errorMessage.classList.remove('hidden');
}

function formatNumber(value) {
  if (value === null || value === undefined) {
    return '-';
  }
  return new Intl.NumberFormat('en-US').format(value);
}

function buildFlowItem({ title, value, type, address }) {
  const item = document.createElement('div');
  item.className = 'flow-item';

  const tag = document.createElement('div');
  tag.className = 'tag';
  tag.textContent = type || 'unknown';

  const main = document.createElement('div');
  main.textContent = title;

  const valueLine = document.createElement('div');
  valueLine.className = 'value';
  valueLine.textContent = `${formatNumber(value)} sats`;

  const addressLine = document.createElement('div');
  addressLine.className = 'address';
  addressLine.textContent = address || '-';

  item.append(tag, main, valueLine, addressLine);
  return item;
}

function renderWarnings(warnings) {
  elements.warningDetails.innerHTML = '';
  if (!warnings || warnings.length === 0) {
    const ok = document.createElement('div');
    ok.className = 'success-item';
    ok.textContent = 'No warnings detected.';
    elements.warningDetails.append(ok);
    return;
  }
  warnings.forEach((warning) => {
    const item = document.createElement('div');
    item.className = 'warning-item';
    item.textContent = warning.code;
    elements.warningDetails.append(item);
  });
}

function renderSegwitSavings(segwit) {
  elements.segwitDetails.innerHTML = '';
  if (!segwit) {
    const note = document.createElement('div');
    note.textContent = 'No SegWit data available for this transaction.';
    elements.segwitDetails.append(note);
    return;
  }

  const fields = [
    ['Witness bytes', segwit.witness_bytes],
    ['Non-witness bytes', segwit.non_witness_bytes],
    ['Total bytes', segwit.total_bytes],
    ['Weight actual', segwit.weight_actual],
    ['Weight if legacy', segwit.weight_if_legacy],
    ['Savings (%)', segwit.savings_pct]
  ];

  fields.forEach(([label, value]) => {
    const row = document.createElement('div');
    row.textContent = `${label}: ${formatNumber(value)}`;
    elements.segwitDetails.append(row);
  });
}

function renderTimelocks(data) {
  elements.timelockDetails.innerHTML = '';

  const rbf = document.createElement('div');
  rbf.textContent = `RBF signaling: ${data.rbf_signaling ? 'Yes' : 'No'}`;
  elements.timelockDetails.append(rbf);

  const locktime = document.createElement('div');
  locktime.textContent = `Locktime: ${data.locktime_type} (${data.locktime_value})`;
  elements.timelockDetails.append(locktime);

  data.vin.forEach((input, index) => {
    const relative = input.relative_timelock;
    const entry = document.createElement('div');
    if (!relative || !relative.enabled) {
      entry.textContent = `Input ${index + 1}: relative timelock disabled`;
    } else {
      entry.textContent = `Input ${index + 1}: ${relative.type} ${formatNumber(relative.value)}`;
    }
    elements.timelockDetails.append(entry);
  });
}

function renderFlow(data) {
  elements.vinList.innerHTML = '';
  elements.voutList.innerHTML = '';

  data.vin.forEach((input, index) => {
    const isCoinbase = input.script_type === 'coinbase' || !input.prevout;
    const addressLabel = isCoinbase ? 'Coinbase' : input.address || 'Unknown address';
    const value = input.prevout ? input.prevout.value_sats : 0;
    const item = buildFlowItem({
      title: `Input ${index + 1}`,
      value,
      type: input.script_type,
      address: addressLabel
    });
    elements.vinList.append(item);
  });

  data.vout.forEach((output) => {
    const isOpReturn = output.script_type === 'op_return';
    const addressLabel = isOpReturn
      ? output.op_return_data_utf8 || output.op_return_data_hex || 'OP_RETURN'
      : output.address || 'Unknown address';
    const item = buildFlowItem({
      title: `Output ${output.n + 1}`,
      value: output.value_sats,
      type: output.script_type,
      address: addressLabel
    });
    elements.voutList.append(item);
  });
}

function renderOverview(data) {
  elements.txid.textContent = data.txid || '-';
  elements.feeSats.textContent = formatNumber(data.fee_sats);
  elements.feeRate.textContent = `${formatNumber(data.fee_rate_sat_vb)} sat/vB`;
  elements.weight.textContent = formatNumber(data.weight);
  elements.vbytes.textContent = formatNumber(data.vbytes);
}

function renderStory(data) {
  if (!elements.storyView) return;
  elements.storyView.innerHTML = '';

  const inputCount = data.vin ? data.vin.length : 0;
  const outputCount = data.vout ? data.vout.length : 0;
  const fee = data.fee_sats;
  const feeRate = data.fee_rate_sat_vb;
  const isSegWit = data.segwit;
  const rbf = data.rbf_signaling;
  const warnings = data.warnings || [];

  const lines = [
    '<strong>What happened?</strong> This transaction spent ' + inputCount + ' input' + (inputCount !== 1 ? 's' : '') + ' (old unspent coins) and created ' + outputCount + ' output' + (outputCount !== 1 ? 's' : '') + ' (new unspent coins).',
    '<strong>Who paid whom?</strong> Senders committed ' + formatNumber(data.total_input_sats) + ' sats; receivers got ' + formatNumber(data.total_output_sats) + ' sats across ' + outputCount + ' output' + (outputCount !== 1 ? 's' : '') + '.',
    '<strong>What did it cost?</strong> The miner fee was ' + formatNumber(fee) + ' sats (' + feeRate + ' sat/vB). ' + (isSegWit ? 'SegWit discounts witness data, reducing the effective size.' : 'This is a legacy (non-SegWit) transaction with no witness discount.'),
    '<strong>Is anything risky?</strong> ' + (warnings.length === 0 ? 'No warnings detected.' : warnings.map(function (w) { return w.code; }).join(', ') + '.') + (rbf ? ' RBF is signaled — the sender can replace this transaction before confirmation.' : '')
  ];

  lines.forEach(function (html) {
    var p = document.createElement('p');
    p.className = 'story-line';
    p.innerHTML = html;
    elements.storyView.append(p);
  });
}

function renderTransactionView(data) {
  renderStory(data);
  renderOverview(data);
  renderFlow(data);
  renderSegwitSavings(data.segwit_savings);
  renderTimelocks(data);
  renderWarnings(data.warnings);
}

function renderBlockOverview(block) {
  elements.blockTxCount.textContent = formatNumber(block.tx_count);
  elements.blockTotalFees.textContent = formatNumber(block.block_stats.total_fees_sats);
  elements.blockTotalWeight.textContent = formatNumber(block.block_stats.total_weight);
  elements.blockAvgFeeRate.textContent = `${formatNumber(block.block_stats.avg_fee_rate_sat_vb)} sat/vB`;
}

function renderBlockTransactions(block) {
  elements.blockTxList.innerHTML = '';

  block.transactions.forEach((tx, index) => {
    const item = document.createElement('button');
    item.type = 'button';
    item.className = 'tx-item';

    const title = document.createElement('div');
    title.className = 'tx-title mono';
    title.textContent = tx.txid;

    const meta = document.createElement('div');
    meta.className = 'tx-meta';
    meta.textContent = `Fee: ${formatNumber(tx.fee_sats)} sats · vBytes: ${formatNumber(tx.vbytes)}`;

    item.append(title, meta);
    item.addEventListener('click', () => {
      elements.blockTxList.querySelectorAll('.tx-item').forEach((node) => {
        node.classList.remove('active');
      });
      item.classList.add('active');
      renderTransactionView(tx);
      elements.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
      const resultsContainer = document.querySelector('.results-container');
      if (resultsContainer) {
        resultsContainer.scrollIntoView({ behavior: 'smooth' });
      }
    });

    if (index === 0) {
      item.classList.add('active');
    }

    elements.blockTxList.append(item);
  });

  const firstTx = block.transactions[0];
  if (firstTx) {
    renderTransactionView(firstTx);
  }
}

function setMode(mode) {
  const isTx = mode === 'tx';
  elements.txForm.classList.toggle('hidden', !isTx);
  elements.blockForm.classList.toggle('hidden', isTx);
  elements.txModeBtn.classList.toggle('active', isTx);
  elements.blockModeBtn.classList.toggle('active', !isTx);
  setError('');
}

function setTxInputMode(mode) {
  txInputMode = mode;
  const isRaw = mode === 'raw';
  elements.rawInputs.classList.toggle('hidden', !isRaw);
  elements.fixtureInputs.classList.toggle('hidden', isRaw);
  elements.rawModeBtn.classList.toggle('active', isRaw);
  elements.fixtureModeBtn.classList.toggle('active', !isRaw);
}

async function handleAnalyze() {
  setError('');

  let rawTx, prevoutsPayload;

  if (txInputMode === 'fixture') {
    // Parse a full fixture JSON blob
    let fixture;
    try {
      fixture = JSON.parse(elements.fixtureJson.value.trim());
    } catch {
      setError('Fixture JSON must be valid JSON.');
      return;
    }
    rawTx = fixture.raw_tx;
    prevoutsPayload = fixture.prevouts || [];
    if (!rawTx) {
      setError('Fixture JSON is missing the raw_tx field.');
      return;
    }
  } else {
    // Raw hex + prevouts mode
    try {
      prevoutsPayload = elements.prevouts.value.trim()
        ? JSON.parse(elements.prevouts.value)
        : [];
    } catch {
      setError('Prevouts must be valid JSON.');
      return;
    }
    rawTx = elements.rawTx.value.trim();
    if (!rawTx) {
      setError('Raw transaction hex is required.');
      return;
    }
  }

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_tx: rawTx, prevouts: prevoutsPayload })
    });
    const data = await response.json();

    if (!response.ok || data.ok === false) {
      setError(data.error?.message || 'Unable to analyze transaction.');
      elements.results.classList.add('hidden');
      return;
    }

    elements.results.classList.remove('hidden');
    elements.blockOverview.classList.add('hidden');
    elements.blockTransactions.classList.add('hidden');
    renderTransactionView(data);
  } catch (error) {
    setError('Network error. Please try again.');
  }
}

async function handleAnalyzeBlock() {
  setError('');

  const originalLabel = elements.analyzeBlockButton.textContent;
  elements.analyzeBlockButton.textContent = 'Processing...';
  elements.analyzeBlockButton.disabled = true;

  const blkFile = elements.blkFile.files[0];
  const revFile = elements.revFile.files[0];
  const xorFile = elements.xorFile.files[0];

  if (!blkFile || !revFile || !xorFile) {
    setError('Please select BLK, REV, and XOR files.');
    return;
  }

  const formData = new FormData();
  formData.append('blk', blkFile);
  formData.append('rev', revFile);
  formData.append('xor', xorFile);

  try {
    const response = await fetch('/api/analyze-block', {
      method: 'POST',
      body: formData
    });
    const data = await response.json();

    if (!response.ok || data.error) {
      setError(data.error?.message || 'Unable to analyze block.');
      elements.results.classList.add('hidden');
      return;
    }

    elements.results.classList.remove('hidden');
    elements.blockOverview.classList.remove('hidden');
    elements.blockTransactions.classList.remove('hidden');
    renderBlockOverview(data);
    renderBlockTransactions(data);
  } catch (error) {
    setError('Network error. Please try again.');
  } finally {
    elements.analyzeBlockButton.textContent = originalLabel;
    elements.analyzeBlockButton.disabled = false;
  }
}

elements.analyzeButton.addEventListener('click', handleAnalyze);
elements.analyzeBlockButton.addEventListener('click', handleAnalyzeBlock);
elements.txModeBtn.addEventListener('click', () => setMode('tx'));
elements.blockModeBtn.addEventListener('click', () => setMode('block'));
elements.rawModeBtn.addEventListener('click', () => setTxInputMode('raw'));
elements.fixtureModeBtn.addEventListener('click', () => setTxInputMode('fixture'));

setMode('tx');
setTxInputMode('raw');
