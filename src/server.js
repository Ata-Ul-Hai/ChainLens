const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const Transaction = require('./transaction.js');
const { parseBlockFiles } = require('./block_parser.js');

const app = express();
fs.mkdirSync('uploads', { recursive: true });
const upload = multer({ dest: 'uploads/' });

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

app.get('/api/health', (req, res) => {
  res.status(200).json({ ok: true });
});

app.post('/api/analyze', (req, res) => {
  try {
    const { raw_tx, prevouts } = req.body;
    if (!raw_tx) {
      throw new Error("Missing raw_tx in request body");
    }
    const tx = Transaction.parse(raw_tx, prevouts || []);
    res.status(200).json(tx.toJSON());
  } catch (error) {
    res.status(400).json({
      ok: false,
      error: {
        code: "PARSE_ERROR",
        message: error.message
      }
    });
  }
});

app.post(
  '/api/analyze-block',
  upload.fields([{ name: 'blk' }, { name: 'rev' }, { name: 'xor' }]),
  (req, res) => {
    let blkPath;
    let revPath;
    let xorPath;
    try {
      if (!req.files || !req.files.blk || !req.files.rev || !req.files.xor) {
        return res.status(400).json({
          ok: false,
          error: {
            code: "UPLOAD_ERROR",
            message: "Missing blk, rev, or xor file"
          }
        });
      }

      blkPath = req.files.blk[0].path;
      revPath = req.files.rev[0].path;
      xorPath = req.files.xor[0].path;

      const blocks = parseBlockFiles(blkPath, revPath, xorPath);
      return res.status(200).json(blocks[0]);
    } catch (error) {
      return res.status(400).json({
        ok: false,
        error: {
          code: "PARSE_ERROR",
          message: error.message
        }
      });
    } finally {
      if (blkPath) {
        fs.unlinkSync(blkPath);
      }
      if (revPath) {
        fs.unlinkSync(revPath);
      }
      if (xorPath) {
        fs.unlinkSync(xorPath);
      }
    }
  }
);

const port = Number(process.argv[2]);
const host = '127.0.0.1';

app.listen(port, host);
