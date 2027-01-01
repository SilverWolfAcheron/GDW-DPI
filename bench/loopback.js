// node bench/loopback.js <main.exe> <udp|mix|burst|http|new> <events/s> <seconds> [workers]
// Sends to a private loopback listener only. UDP events are datagrams. TCP events
// are HTTP requests, not packets (the OS can split or coalesce TCP writes).
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setImmediate: next, setTimeout: delay } = require('node:timers/promises');
const net = require('node:net');
const dgram = require('node:dgram');
const [exe, mode, rateArg, durationArg, workers = '4'] = process.argv.slice(2);
const rate = Number(rateArg), seconds = Number(durationArg);
const local = '127.0.0.1';
const tcp = mode === 'http' || mode === 'new';
const request = Buffer.from('GET / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n');
const packets = (mode === 'mix' ? [32, 64, 256, 1400] : [32]).map(n => Buffer.alloc(n));
const clients = new Set();
let received = 0;

async function run() {
    if (!['udp','mix','burst','http','new'].includes(mode) ||
        !Number.isSafeInteger(rate) || rate < 1 || !Number.isSafeInteger(seconds) || seconds < 1)
        throw Error('Expected main.exe, mode, positive integer events/s and seconds');
    const sink = tcp ? net.createServer(socket => {
        socket.on('data', bytes => { received += bytes.length; });
    }) : dgram.createSocket('udp4');
    if (tcp) sink.listen(0, local);
    else {
        sink.on('message', () => { received++; });
        sink.bind(0, local);
    }
    await once(sink, 'listening');
    const port = sink.address().port;
    const filter = 'ip and src host ' + local + ' and dst host ' + local +
                   ' and ' + (tcp ? 'tcp' : 'udp') + ' dst port ' + port;
    const child = spawn(exe, ['-i', '\\Device\\NPF_Loopback', '-f', filter, '-j', workers,
        '-T', '10', '-s', '65535', '-d', String(seconds + 2), '-q'], {windowsHide: true});
    const exit = once(child, 'close');
    const watchdog = setTimeout(() => child.kill(), (seconds + 12) * 1000);
    let log = '';
    child.stdout.setEncoding('utf8').on('data', part => { log += part; });
    child.stderr.pipe(process.stderr);
    const udp = tcp ? null : dgram.createSocket('udp4');
    async function connect() {
        const c = net.createConnection(port, local);
        clients.add(c);
        c.once('close', () => clients.delete(c));
        await once(c, 'connect');
        c.setNoDelay(true);
        return c;
    }
    try {
        while (!log.includes('Capturing on ') && child.exitCode === null && !child.killed)
            await Promise.race([delay(10), exit]);
        if (!log.includes('Capturing on ')) throw Error('Capture did not start: ' + log);
        const keep = [];
        if (mode === 'http') for (let i = 0; i < 16; ++i) keep.push(await connect());
        let sent = 0;
        const begin = performance.now();
        while (performance.now() - begin < seconds * 1000) {
            const ms = performance.now() - begin;
            const elapsed = mode === 'burst' ? Math.ceil(ms / 100) * 100 : ms;
            const target = Math.min(Math.ceil(elapsed * rate / 1000), rate * seconds, sent + 128);
            for (; sent < target; sent++) {
                if (udp) udp.send(packets[sent % packets.length], port, local);
                else if (mode === 'new') (await connect()).end(request);
                else {
                    const c = keep[sent % keep.length];
                    if (!c.write(request)) await once(c, 'drain');
                }
            }
            await next();
        }
        const elapsed = performance.now() - begin;
        for (const c of keep) c.end();
        const [code] = await exit;
        if (code !== 0) throw Error('Capture failed: ' + code + '\n' + log);
        const counts = /accounting: captured=(\d+) processed=(\d+) registered=(\d+) unregistered=(\d+) queue_drops=(\d+) waits=(\d+) balanced=yes/.exec(log);
        const delays = /batch_wait_us_upper: p95=(\d+) p99=(\d+)/.exec(log);
        const driver = /driver stats: recv=(\d+) drop=(\d+) ifdrop=(\d+)/.exec(log);
        const parsed = /JA4H: parsed=(\d+)/.exec(log);
        if (!counts) throw Error('Missing or inconsistent accounting\n' + log);
        console.log(JSON.stringify({mode, rate, seconds, workers: +workers, sent,
            achieved: Math.round(sent * 1000 / elapsed), received: tcp ? received / request.length : received,
            captured: +counts[1], processed: +counts[2], unregistered: +counts[4], queueDrops: +counts[5],
            waits: +counts[6], driverRecv: driver && +driver[1], driverDrop: driver && +driver[2],
            ifDrop: driver && +driver[3], parsed: tcp ? Number(parsed?.[1] ?? 0) : null,
            batchP95usUpper: delays && +delays[1], batchP99usUpper: delays && +delays[2]}));
        if (process.env.GDW_LIVE_LOG) require('node:fs').writeFileSync(process.env.GDW_LIVE_LOG, log);
    } finally {
        clearTimeout(watchdog);
        if (child.exitCode === null) child.kill();
        for (const c of clients) c.destroy();
        if (udp) udp.close();
        sink.close();
    }
}
run().catch(e => { console.error(e); process.exitCode = 1; });
