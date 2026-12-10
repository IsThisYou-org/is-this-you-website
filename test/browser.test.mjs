import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const htdocs = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'htdocs');

function chromeBin() {
    const candidates = [
        process.env.CHROME_PATH,
        '/usr/bin/google-chrome',
        '/usr/bin/google-chrome-stable',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser',
    ].filter(Boolean);
    return candidates.find((candidate) => fs.existsSync(candidate));
}

function freePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.listen(0, '127.0.0.1', () => {
            const { port } = server.address();
            server.close((err) => err ? reject(err) : resolve(port));
        });
    });
}

function startSite() {
    const root = path.resolve(htdocs);
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        let pathname = decodeURIComponent(url.pathname);
        if (pathname.endsWith('/')) pathname += 'index.html';
        const file = path.resolve(root, '.' + pathname);
        if (file !== root && !file.startsWith(root + path.sep)) {
            res.writeHead(403);
            res.end();
            return;
        }
        fs.readFile(file, (err, data) => {
            if (err) {
                res.writeHead(404);
                res.end();
                return;
            }
            const ext = path.extname(file);
            const types = { '.html': 'text/html', '.js': 'text/javascript' };
            res.writeHead(200, { 'content-type': types[ext] || 'application/octet-stream' });
            res.end(data);
        });
    });
    return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve(server));
    });
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function connectCdp(port, profile, logPath) {
    let version;
    let lastError = '';
    for (let i = 0; i < 150; i++) {
        let activePort = port;
        try {
            const active = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8');
            const parsed = Number(active.split('\n')[0]);
            if (parsed) activePort = parsed;
        } catch {
            // Chrome writes this file once the debugging port is open.
        }
        for (const host of ['127.0.0.1', 'localhost']) {
            try {
                version = await (await fetch('http://' + host + ':' + activePort + '/json/version')).json();
                version = { ...version, webSocketDebuggerUrl: version.webSocketDebuggerUrl.replace(/^ws:\/\/(\[::1\]|localhost)/, 'ws://127.0.0.1') };
                break;
            } catch (err) {
                lastError = err.message;
            }
        }
        if (version) break;
        await sleep(100);
    }
    if (!version) {
        let log = '';
        try {
            log = fs.readFileSync(logPath, 'utf8').slice(-4000);
        } catch {
            log = '';
        }
        const error = new Error('Chrome did not open a debugging port: ' + lastError + '\n' + log);
        error.chromeLog = log;
        throw error;
    }
    const socket = new WebSocket(version.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
        socket.addEventListener('open', resolve);
        socket.addEventListener('error', reject);
    });
    let id = 0;
    const pending = new Map();
    socket.addEventListener('message', (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id && pending.has(msg.id)) {
            pending.get(msg.id)(msg);
            pending.delete(msg.id);
        }
    });
    function send(method, params = {}, sessionId) {
        const msgId = ++id;
        return new Promise((resolve) => {
            pending.set(msgId, resolve);
            const payload = { id: msgId, method, params };
            if (sessionId) payload.sessionId = sessionId;
            socket.send(JSON.stringify(payload));
        });
    }
    return { socket, send };
}

async function openPage(send, url) {
    const created = await send('Target.createTarget', { url: 'about:blank' });
    const targetId = created.result.targetId;
    const attached = await send('Target.attachToTarget', { targetId, flatten: true });
    const sessionId = attached.result.sessionId;
    await send('Runtime.enable', {}, sessionId);
    await send('Page.enable', {}, sessionId);
    await send('Page.navigate', { url }, sessionId);
    return sessionId;
}

async function evalPage(send, sessionId, expression) {
    const result = await send('Runtime.evaluate', {
        expression,
        awaitPromise: true,
        returnByValue: true,
    }, sessionId);
    if (result.result.exceptionDetails) {
        const details = result.result.exceptionDetails;
        throw new Error(details.text + ' ' + (details.exception && details.exception.description || ''));
    }
    return result.result.result.value;
}

async function waitFor(send, sessionId, expression) {
    for (let i = 0; i < 80; i++) {
        const value = await evalPage(send, sessionId, expression);
        if (value) return value;
        await sleep(100);
    }
    throw new Error('Timed out waiting for ' + expression);
}

const VERIFY_ZONE = `
(async () => {
  const dns = await import('/dnssec.js');
  const output = JSON.parse(document.getElementById('output').value);
  const rrsigs = output.filter((record) => record.type === 46);
  const dnskeys = output.filter((record) => record.type === 48).map((record) => dns.parseDNSKEY(record.rdata));
  const failed = [];
  let checked = 0;
  for (const sig of rrsigs) {
    const parsed = dns.parseRRSIG(sig.rdata);
    const covered = output.filter((record) => record.type === parsed.typeCovered && record.name.toLowerCase() === sig.name.toLowerCase());
    const records = [];
    for (const record of covered) {
      if (typeof record.rdata === 'string') {
        records.push({ rdata: record.rdata });
      } else if (record.type === 1) {
        records.push({ rdata: new Uint8Array(record.data.split('.').map((part) => Number(part))) });
      } else if (record.type === 2) {
        records.push({ rdata: dns.nameToWire(record.data) });
      }
    }
    if (!records.length || records.length !== covered.length) continue;
    const key = dnskeys.find((dnskey) => dnskey.keyTag === parsed.keyTag);
    const result = await dns.verifyRrset({
      rrsig: parsed,
      dnskey: key,
      records,
      ownerName: sig.name,
      rrtype: parsed.typeCovered,
    });
    checked++;
    if (!result.valid) failed.push(parsed.typeCovered + ' ' + result.detail);
  }
  return {
    algorithms: [...new Set(rrsigs.map((record) => dns.parseRRSIG(record.rdata).algorithm))],
    lengths: [...new Set(rrsigs.map((record) => dns.parseRRSIG(record.rdata).signature.length))],
    dnskeyAlgorithms: dnskeys.map((dnskey) => dnskey.algorithm),
    checked,
    failed,
  };
})()
`;

test('browser signer defaults to ES256, signs ES384, and the live validator accepts algorithm 13', async () => {
    const bin = chromeBin();
    assert.ok(bin, 'Chrome is required for the browser functional test');
    const site = await startSite();
    const debugPort = await freePort();
    const origin = 'http://127.0.0.1:' + site.address().port;
    const profile = fs.mkdtempSync('/tmp/dnssec-chrome-');
    const logPath = profile + '.log';
    const logFd = fs.openSync(logPath, 'a');
    const chromeEnv = { ...process.env };
    delete chromeEnv.DBUS_SESSION_BUS_ADDRESS;
    delete chromeEnv.DBUS_SYSTEM_BUS_ADDRESS;
    const chrome = spawn(bin, [
        '--headless=new',
        '--disable-gpu',
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--no-first-run',
        '--no-default-browser-check',
        '--password-store=basic',
        '--disable-features=MediaRouter',
        '--remote-debugging-address=127.0.0.1',
        '--remote-allow-origins=*',
        '--remote-debugging-port=' + debugPort,
        '--user-data-dir=' + profile,
        'about:blank',
    ], { stdio: ['ignore', logFd, logFd], env: chromeEnv });

    try {
        const { socket, send } = await connectCdp(debugPort, profile, logPath);
        const signer = await openPage(send, origin + '/zy8nBizE.html');
        await waitFor(send, signer, `typeof generateKeys === 'function'`);
        assert.equal(await evalPage(send, signer, `document.getElementById('algorithm').value`), '13');

        await evalPage(send, signer, `generateKeys()`);
        const keys13 = await waitFor(send, signer, `document.getElementById('keys').innerText`);
        assert.match(keys13, /Algorithm: 13 \(ECDSAP256SHA256 \/ ES256\)/);
        assert.match(keys13, /IN DS \d+ 13 2 [0-9A-F]+/);
        assert.doesNotMatch(keys13, /ES384/);

        await evalPage(send, signer, `signZone()`);
        await waitFor(send, signer, `document.getElementById('output').value.length > 10`);
        const signed13 = await evalPage(send, signer, VERIFY_ZONE);
        assert.deepEqual(signed13.algorithms, [13]);
        assert.deepEqual(signed13.lengths, [64]);
        assert.deepEqual(signed13.dnskeyAlgorithms, [13, 13]);
        assert.ok(signed13.checked >= 4, JSON.stringify(signed13));
        assert.deepEqual(signed13.failed, []);

        const mismatch = await evalPage(send, signer, `
          (() => {
            window.__alert = '';
            window.alert = (message) => { window.__alert = message; };
            const before = document.getElementById('output').value;
            document.getElementById('algorithm').value = '14';
            signZone();
            return { alerted: window.__alert, unchanged: document.getElementById('output').value === before };
          })()
        `);
        assert.match(mismatch.alerted, /Generate keys again/);
        assert.equal(mismatch.unchanged, true);

        await evalPage(send, signer, `generateKeys()`);
        const keys14 = await waitFor(send, signer, `document.getElementById('keys').innerText.includes('ES384') && document.getElementById('keys').innerText`);
        assert.match(keys14, /Algorithm: 14 \(ECDSAP384SHA384 \/ ES384\)/);
        assert.match(keys14, /IN DS \d+ 14 4 [0-9A-F]+/);

        await evalPage(send, signer, `signZone()`);
        await sleep(200);
        const signed14 = await evalPage(send, signer, VERIFY_ZONE);
        assert.deepEqual(signed14.algorithms, [14]);
        assert.deepEqual(signed14.lengths, [96]);
        assert.deepEqual(signed14.dnskeyAlgorithms, [14, 14]);
        assert.ok(signed14.checked >= 4, JSON.stringify(signed14));
        assert.deepEqual(signed14.failed, []);

        const validator = await openPage(send, origin + '/validator.html');
        const text = await waitFor(send, validator, `
          (() => {
            const body = document.getElementById('results').innerText;
            if (body.includes('VALID') || body.includes('INVALID') || body.includes('Error')) return body;
            return '';
          })()
        `);
        assert.match(text, /RRSIG ✓ VALID/);
        assert.match(text, /RRSIG \(DNSKEY\) ✓ VALID/);
        assert.match(text, /ES256|ES384/);
        assert.doesNotMatch(text, /INVALID/);
        assert.doesNotMatch(text, /unsupported/);
        socket.close();
    } finally {
        const exited = new Promise((resolve) => chrome.once('exit', resolve));
        chrome.kill('SIGKILL');
        await Promise.race([exited, sleep(1000)]);
        fs.closeSync(logFd);
        await new Promise((resolve) => site.close(resolve));
        try {
            fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
            fs.rmSync(logPath, { force: true });
        } catch {
            // Chrome can still be releasing the profile after it is killed.
        }
    }
});
