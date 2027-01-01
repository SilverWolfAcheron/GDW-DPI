// node bench/genhello.js <output.pcap>
// Offline benchmark only. Reuse the single Ethernet/IPv4/TCP ClientHello fixture.
// Change the TCP source port every millisecond and reuse each tuple after 60 seconds.
'use strict';
const fs = require('node:fs');
const {join} = require('node:path');
const target = process.argv[2];
if (!target) throw Error('Usage: node bench/genhello.js <output.pcap>');
const src = fs.readFileSync(join(__dirname, 'ref', 'tls12.pcap'));
const rec = src.subarray(24);
if (src.readUInt32LE(0) !== 0xa1b2c3d4 || src.readUInt32LE(20) !== 1 ||
    rec.readUInt32LE(8) !== rec.length - 16 || rec[30] !== 0x45 || rec[39] !== 6 ||
    rec.readUInt16BE(52) !== 443 || rec[62] !== 0x50 || rec[70] !== 22 || rec[75] !== 1)
    throw Error('Unexpected tls12.pcap layout');
const out = fs.openSync(target,'wx');
try {
    const chunk = Buffer.alloc(1000 * rec.length);
    fs.writeFileSync(out,src.subarray(0,24));
    rec.writeUInt16BE(0,66); // Synthetic input, no TCP checksum.
    for (let i=0; i<150000; ++i) {
        rec.writeUInt32LE(1700000000 + Math.floor(i/1000),0);
        rec.writeUInt32LE(1000 * (i%1000),4);
        rec.writeUInt16BE(1024 + i%60000,50);
        rec.copy(chunk,rec.length * (i%1000));
        if (i%1000 === 999) fs.writeFileSync(out,chunk);
    }
} finally {
    fs.closeSync(out);
}
