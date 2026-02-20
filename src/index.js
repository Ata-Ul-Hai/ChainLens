const fs = require('fs');
const Transaction = require('./transaction.js');

try {
    const fixturePath = process.argv[2];
    if (!fixturePath) {
        throw new Error("No fixture file provided");
    }

    // Read and parse the single fixture file
    const fixtureData = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    
    // Parse the transaction
    const tx = Transaction.parse(fixtureData.raw_tx, fixtureData.prevouts);
    const jsonOutput = tx.toJSON();

    // The cli.sh requires writing to out/<txid>.json
    fs.writeFileSync(`out/${tx.txid}.json`, JSON.stringify(jsonOutput, null, 2));

    // The cli.sh also requires printing to stdout
    console.log(JSON.stringify(jsonOutput, null, 2));

} catch (error) {
    console.error(JSON.stringify({ ok: false, error: { code: "EXECUTION_ERROR", message: error.message } }));
    process.exit(1);
}