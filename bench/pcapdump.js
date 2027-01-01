// 极简 pcap 转储：打印每个 TCP 负载的前若干字节（写测试脚本时的排查工具，非构建产物）
// 用法: node bench\pcapdump.js <file.pcap> [maxBytes]
const fs = require('fs');
const file = process.argv[2];
const maxBytes = parseInt(process.argv[3] || '160', 10);
const buf = fs.readFileSync(file);
const magic = buf.readUInt32LE(0);
const le = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d;
const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
const linktype = u32(20);
console.log('magic=0x' + magic.toString(16) + ' linktype=' + linktype);
let off = 24, n = 0;
while (off + 16 <= buf.length) {
  const incl = u32(off + 8);
  off += 16;
  if (off + incl > buf.length) break;
  const pkt = buf.subarray(off, off + incl);
  off += incl;
  ++n;
  let l3, base = 14;
  if (linktype === 0 || linktype === 108) {           // DLT_NULL / DLT_LOOP：4 字节地址族
    base = 4;
    l3 = pkt.subarray(base);
  } else if (linktype === 101 || linktype === 12) {   // RAW
    base = 0;
    l3 = pkt;
  } else {
    const et = pkt.length >= 14 ? pkt.readUInt16BE(12) : 0;
    if (et !== 0x0800) { console.log(`#${n} ethertype=0x${et.toString(16)}`); continue; }
    l3 = pkt.subarray(base);
  }
  const ihl = (l3[0] >> 4) === 6 ? 40 : (l3[0] & 0xf) * 4;
  const proto = (l3[0] >> 4) === 6 ? l3[6] : l3[9];
  if (proto !== 6) { console.log(`#${n} proto=${proto}`); continue; }
  const l4 = l3.subarray(ihl);
  const sport = l4.readUInt16BE(0), dport = l4.readUInt16BE(2);
  const doff = ((l4[12] >> 4) & 0xf) * 4;
  const flags = l4[13];
  const payload = l4.subarray(doff);
  if (!payload.length) continue;
  const s = payload.subarray(0, maxBytes).toString('latin1');
  console.log(`#${n} ${sport}->${dport} flags=0x${flags.toString(16)} len=${payload.length} ${JSON.stringify(s)}`);
}
console.log('packets=' + n);
