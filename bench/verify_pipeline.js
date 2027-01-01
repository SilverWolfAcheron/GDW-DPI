// Run after building main, flowview, genhttp and readonly into the same directory.
// node bench/verify_pipeline.js out/optimized
'use strict';
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const {join, resolve} = require('node:path');
const {tmpdir} = require('node:os');
const fs = require('node:fs');
const bin = resolve(process.argv[2] || 'out/optimized');
const tmp = fs.mkdtempSync(join(tmpdir(), 'gdw-regression-'));
const ref = name => join(__dirname, 'ref', name);

function exec(name, args, status = 0) {
    const p = spawnSync(join(bin, name + '.exe'), args.map(String), {
        encoding: 'utf8', windowsHide: true, timeout: 30000, maxBuffer: 8 << 20
    });
    if (p.error) throw p.error;
    const log = p.stdout + p.stderr;
    assert.equal(p.status, status, name + ' ' + args.join(' ') + '\n' + log.slice(-1500));
    return log;
}
function generate(n, mode) {
    const path = join(tmp, mode + n + '.pcap');
    exec('genhttp', [n, path, mode]);
    return path;
}
function replay(path, j = 1, ...opts) {
    const log = exec('main', ['-r', path, '-j', j, ...opts]);
    assert.match(log, /queue_drops=0 waits=\d+ balanced=yes/);
    return log;
}
function write(name, ...chunks) {
    const file = join(tmp, name + '.pcap');
    fs.writeFileSync(file, Buffer.concat(chunks));
    return file;
}
function verifySplit() {
    const serial = generate(4097, 'serial');
    const over = generate(4097, 'interleave');
    let reference, rows;
    for (const [file, n] of [[serial,4097], [generate(4096, 'interleave'),4096], [over,4097]]) {
        for (const j of [1,2,4,8]) {
            const log = replay(file, j);
            assert.ok(log.includes('JA4H: parsed=' + n + ' distinct=4 unrecorded=0'));
            assert.match(log, /incomplete_lost=0 /);
            const counts = log.match(/^ +\d+ +\w+_\w+_\w+_\w+ +[A-Z]+ ver=.*$/gm).sort();
            if (n === 4097) assert.deepEqual(counts, reference ??= counts);
        }
        const log = exec('flowview', ['-r', file, '--only-fp', '--cols', 'srcip,sport,dstip,dport,ja4h']);
        assert.ok(log.includes('with-fingerprint=' + n + ')'));
        const result = log.match(/^10\..*$/gm).sort();
        assert.equal(result.length, n);
        if (n === 4097) assert.deepEqual(result, rows ??= result);
    }
    for (const n of [4159,4160,4161,4200]) {
        const log = replay(generate(n, 'interleave'));
        assert.ok(log.includes('incomplete_lost=' + Math.max(0,n-4160) + ' blocks=65'));
        assert.ok(log.includes('parsed=' + Math.min(n,4160) + ' distinct=4'));
    }
    const limited = exec('flowview',['-r', serial, '-c',16,'--limit',1]);
    assert.match(limited, /registered=32 unregistered=8162 attached=16 unattached=4081/);
    assert.match(replay(over, 2, '-x'), /parsed=4097 distinct=4/);
    assert.doesNotMatch(replay(over, 2, '-X'), /JA4H: parsed/);
    assert.doesNotMatch(replay(over, 4, '-x', '-X'), /tracking:/);
    assert.match(replay(over, 8, '-n', 17, '-v'), /workers=1/);
    console.log('PASS split, capacity, per-flow fingerprints, CLI modes');
}

function verifyAccounting() {
    const many = generate(600000, 'normal');
    const single = replay(many);
    assert.match(single, /registered=327680 unregistered=272320 /);
    assert.match(single, /parsed=600000 distinct=4 unrecorded=0/);
    assert.match(single, /5 pkts/);
    const ample = replay(many, 1, '-c', 131072);
    assert.match(ample, /identified flows: 120000,/);
    assert.match(ample, /registered=600000 unregistered=0 /);
    const unique = generate(150000,'uniq');
    for (const j of [1,4]) {
        const log = replay(unique, j, '-c', 131072);
        assert.match(log, /parsed=150000 distinct=4096 unrecorded=145904/);
    }
    // Once saturated, a new flow can still match the earliest fingerprint.
    const bytes = fs.readFileSync(unique);
    const again = Buffer.from(bytes.subarray(24,40+bytes.readUInt32LE(32)));
    again.writeUInt16BE(64001,50);
    again.write('new.example.com',again.indexOf('www.example.com'));
    const repeat = write('repeat',bytes,again);
    for (const j of [1,4]) {
        const log = replay(repeat,j,'-c',131072);
        assert.match(log, /parsed=150001 distinct=4096 unrecorded=145904/);
        assert.match(log, /\s2  ge\w+  GET .*host=www\.example\.com/);
    }
    for (const n of [1, 63, 64, 65, 129, 4097, 8193]) {
        assert.ok(replay(many, 4, '-n', n).includes('processed=' + n + ' registered=' + n + ' '));
    }
    console.log('PASS flow accounting, global JA4H limit, partial batches');
}

function verifyTracking() {
    // Source data comes from the generator. Vary only source port, payload, timestamp and TCP sequence.
    const sample = fs.readFileSync(generate(1,'normal'));
    const gh = sample.subarray(0,24);
    const first = 'GET / HTTP/1.1\r\n', last = 'Host: test.local\r\n\r\n', get = first + last;
    function rec(port, payload, seq = 100, time = 0) {
        const buf = Buffer.concat([sample.subarray(24,94), Buffer.from(payload)]);
        buf.writeUInt32LE(1700000000 + time, 0);
        buf.writeUInt32LE(buf.length - 16, 8);
        buf.writeUInt32LE(buf.length - 16, 12);
        buf.writeUInt16BE(buf.length - 30, 32);
        buf.writeUInt16BE(port, 50);
        buf.writeUInt32BE(seq, 54);
        return buf;
    }
    // Three disjoint waves, then revisit ten early flows in descending frequency.
    const waves = Array.from({length:48}, (_,i) => rec(5000+i,get));
    for (let i=0; i<10; ++i) {
        for (let r=1; r<=10-i; ++r) waves.push(rec(5000+i,get,100+r*get.length,60+r));
    }
    const churn = write('churn',gh,...waves);
    const capped = replay(churn,1,'-c',16);
    const full = replay(churn,1,'-c',48);
    assert.match(capped,/captured=103 processed=103 registered=71 unregistered=32/);
    assert.match(full,/captured=103 processed=103 registered=103 unregistered=0/);
    const top = log => log.match(/^ +\d+ pkts.*$/gm);
    assert.deepEqual(top(capped),top(full));
    assert.equal(top(full).length,10);
    for (let i=0; i<10; ++i) {
        const line = top(capped)[i];
        const [,count,bytes] = line.match(/(\d+) pkts\s+(\d+) bytes/);
        assert.equal(+count,11-i);
        assert.equal(+bytes,(11-i)*(54+get.length));
        assert.ok(line.includes(':'+(5000+i)+' ->'));
    }
    // Refresh a split head on an existing HTTP connection, including out-of-order timestamps.
    const fill = Array.from({length:4095}, (_, i) => rec(1000+i,get,100,50));
    const active = write('active',gh,rec(90,get),...fill,rec(90,first,100+get.length,55),
        rec(91,get,100,49),rec(92,get,100,80),rec(90,last,100+get.length+first.length,81));
    const alog = replay(active);
    assert.match(alog, /expired=0 capacity=2 incomplete_lost=0/);
    assert.match(alog, /parsed=4099 /);
    const expired = write('expire',gh,rec(90,first),...fill,rec(91,get,100,61));
    assert.match(replay(expired), /expired=1 capacity=0 incomplete_lost=1/);
    const chunks = [gh];
    const rounds = 8;
    for (let round=0; round<rounds; ++round) {
        for (let i=0; i<4200; ++i) chunks.push(rec(1000+4200*round+i,first));
        for (let i=0; i<4200; ++i) chunks.push(rec(1000+4200*round+i,last,100+first.length));
    }
    const overload = replay(write('overload', Buffer.concat(chunks)));
    assert.match(overload, /incomplete_lost=320 blocks=65 /);
    assert.match(overload, /parsed=33280 /);

    const body = 'POST / HTTP/1.1\r\nHost: test.local\r\nContent-Length: 6\r\n\r\nab';
    const tls = fs.readFileSync(ref('tls12.pcap')).subarray(94);
    const reused = write('reused',gh,rec(93,tls),rec(93,tls,100,10),
        rec(93,tls,100,70),rec(93,tls,100,130));
    for (const j of [1,4]) {
        const out = replay(reused,j);
        assert.match(out, /ClientHello: 3（解析成功 3/);
        assert.match(out, /expired=2 capacity=0 incomplete_lost=0/);
    }
    const hello = join(tmp,'hello.pcap');
    const gen = spawnSync(process.execPath,[join(__dirname,'genhello.js'),hello],{encoding:'utf8'});
    assert.equal(gen.status,0,gen.stderr);
    for (const j of [1,4,16]) {
        const result = replay(hello,j);
        assert.match(result,/ClientHello: 150000（解析成功 150000/);
        assert.match(result,/identified flows: 60000,/);
    }
    const connect = 'CONNECT test.local:443 HTTP/1.1\r\nHost: test.local\r\n\r\n';
    const protocol = write('protocol',gh,
        rec(90,body),rec(90,'cdef'+get,100+body.length),
        rec(91,first),rec(91,first.slice(-3)+last,100+first.length-3),
        rec(92,first),rec(92,last,999),
        rec(93,connect),rec(93,tls.subarray(0,32),100+connect.length),
        rec(93,tls.subarray(32),132+connect.length),rec(93,tls,100+connect.length));
    for (const j of [1,4]) {
        const log = replay(protocol,j);
        assert.match(log, /ClientHello: 1（解析成功 1/);
        assert.match(log, /parsed=4 /);
        assert.match(log, /CONNECT 隧道=1 .*重传裁剪=1 乱序放弃=1/);
    }
    // Large contiguous payload and a hot flow. No record may reference a recycled capture buffer.
    const hot = write('hot',gh,...Array.from({length:256}, (_,i) =>
        rec(80, get.repeat(256),100+i*get.length*256)));
    assert.match(replay(hot,4), /parsed=65536 distinct=1/);
    console.log('PASS activity, expiry, repeated overload, TCP assembly and hot flow');
}

function verifyReaders() {
    const file = generate(100,'normal'), src = fs.readFileSync(file);
    for (const [name, bytes] of [['data',src.subarray(0,-1)],['header',src.subarray(0,35)]]) {
        const bad = write(name,bytes);
        for (const tool of ['main','flowview']) assert.match(exec(tool,['-r',bad],1),/truncated/);
        assert.match(exec('readonly',[bad,0,'block'],1),/truncated/);
        if (name === 'data') assert.match(replay(bad,2,'-n',1), /processed=1 /);
    }
    const be = Buffer.from(src);
    for (let i=0; i<24; i+=4) be.writeUInt32BE(src.readUInt32LE(i),i);
    be.writeUInt16BE(2,4);
    be.writeUInt16BE(4,6);
    for (let i=24; i<src.length; i+=16+src.readUInt32LE(i+8)) {
        for (let j=0; j<16; j+=4) be.writeUInt32BE(src.readUInt32LE(i+j),i+j);
    }
    const opposite = replay(write('opposite',be),4);
    assert.match(opposite,/Reader: pcap-block/);
    assert.match(opposite,/parsed=100 distinct=4/);
    const ng = replay(ref('http1-with-cookies.pcapng'),4);
    assert.match(ng, /Reader: npcap/);
    assert.match(ng, /parsed=1 distinct=1/);
    // http1.pcapng actually contains classic PCAP data.
    const keepAlive = replay(ref('http1.pcapng'),4);
    assert.match(keepAlive, /parsed=56 distinct=9/);
    assert.match(keepAlive, /HTTP 连接 55（候选起点 55）/); // 61 s idle, but contiguous sequence numbers.
    // A legitimate short snapshot and a noncanonical caplen must not shift the next record.
    const firstLen = src.readUInt32LE(32);
    const short = Buffer.from(src.subarray(24,40+64));
    short.writeUInt32LE(64,8);
    const next = src.subarray(40+firstLen);
    const snap = write('snap',src.subarray(0,24),short,next);
    assert.match(replay(snap), /captured=100 processed=100/);
    const unusual = Buffer.from(src);
    unusual.writeUInt32LE(64,16);
    const fallback = write('fallback',unusual);
    assert.match(replay(fallback), /captured=100 processed=100/);
    const nano = Buffer.from(src);
    nano.writeUInt32LE(0xa1b23c4d);
    assert.match(replay(write('nano',nano)), /Reader: npcap/);
    const alpn = ref('tls-alpn-h2.pcap');
    for (const j of [1,2,4,8]) {
        assert.match(replay(alpn,j,'-R'), /t1204h2_cca9_1428ce7b4018 .*sni=www.cloudflare.com/);
    }
    const hdr = Buffer.from(src.subarray(0,24));
    hdr.writeUInt32LE(101,20);
    const packet = Buffer.from(src.subarray(24,40));
    const len = packet.readUInt32LE(8)-14;
    packet.writeUInt32LE(len,8); packet.writeUInt32LE(len,12);
    const raw = write('raw', hdr,packet,src.subarray(54,54+len));
    assert.match(replay(raw,2), /parsed=1 /);
    console.log('PASS truncation, PCAPNG, RAW, opposite-direction SNI');
}

try {
    verifySplit();
    verifyAccounting();
    verifyTracking();
    verifyReaders();
} finally {
    for (const f of fs.readdirSync(tmp)) fs.unlinkSync(join(tmp,f));
    fs.rmdirSync(tmp);
}
