const fs = require('fs');
const Transaction = require('./transaction.js');
const { parseBlockFiles } = require('./block_parser.js');

try {
    const firstArg = process.argv[2];

    // --- BLOCK MODE ---
    if (firstArg === '--block') {
        const blkPath = process.argv[3];
        const revPath = process.argv[4];
        const xorPath = process.argv[5];

        if (!blkPath || !revPath || !xorPath) {
            throw new Error("Block mode requires: --block <blk.dat> <rev.dat> <xor.dat>");
        }

        // Parse block files (outputs JSON to out/<block_hash>.json)
        try {
            parseBlockFiles(blkPath, revPath, xorPath);
        } catch (blockErr) {
            // Structured block errors (e.g. invalid merkle root) include a .structured field
            const errPayload = blockErr.structured
                ? blockErr.structured
                : { ok: false, error: { code: blockErr.code || 'BLOCK_PARSE_ERROR', message: blockErr.message } };
            process.stderr.write(JSON.stringify(errPayload) + '\n');
            process.exit(1);
        }
        process.exit(0);
    }

    // --- SINGLE-TRANSACTION MODE ---
    const fixturePath = firstArg;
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