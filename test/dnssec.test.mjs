import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import {
    ALGORITHMS,
    DEFAULT_ALGORITHM,
    algorithmById,
    algorithmByJose,
    algorithmText,
    buildRrsigHeader,
    bytesToB64,
    calculateKeyTag,
    dnskeyRdata,
    dsDigest,
    generateDnssecKey,
    nameToWire,
    parseDNSKEY,
    parseRRSIG,
    rrWire,
    signCoveredData,
    verifyRawSignature,
    verifyRrset,
} from '../htdocs/dnssec.js';

const A_RDATA = new Uint8Array([82, 68, 70, 165]);

function assertUnsupported(fn) {
    assert.throws(fn, /Unsupported algorithm/);
}

test('default algorithm is ES256 / DNSSEC 13', () => {
    assert.equal(DEFAULT_ALGORITHM, 13);
    assert.equal(ALGORITHMS[DEFAULT_ALGORITHM].jose, 'ES256');
    assert.equal(ALGORITHMS[DEFAULT_ALGORITHM].curve, 'P-256');
    assert.equal(ALGORITHMS[DEFAULT_ALGORITHM].hash, 'SHA-256');
    assert.equal(ALGORITHMS[DEFAULT_ALGORITHM].sigLen, 64);
    assert.equal(ALGORITHMS[14].jose, 'ES384');
    assert.equal(ALGORITHMS[14].curve, 'P-384');
    assert.equal(ALGORITHMS[14].hash, 'SHA-384');
    assert.equal(ALGORITHMS[14].sigLen, 96);
    assert.equal(ALGORITHMS[13].dsDigestType, 2);
    assert.equal(ALGORITHMS[14].dsDigestType, 4);
});

test('rejects algorithms other than ES256 and ES384', () => {
    for (const bad of [0, 1, 5, 8, 12, 15, 16, 255, '0', '15', 'ES512', 'RS256', 'ES256 ', '', 'es256']) {
        assertUnsupported(() => algorithmById(bad));
        assertUnsupported(() => algorithmByJose(bad));
    }
    assert.equal(algorithmByJose('ES256').id, 13);
    assert.equal(algorithmByJose('ES384').id, 14);
    assert.equal(algorithmById('13').jose, 'ES256');
    assert.equal(algorithmById(14).jose, 'ES384');
    assert.match(algorithmText(13), /ES256/);
    assert.match(algorithmText(14), /ES384/);
    assert.match(algorithmText(8), /unsupported/);
});

test('new keys default to ES256 and can be ES384', async () => {
    const es256 = await generateDnssecKey();
    assert.equal(es256.algorithm, 13);
    assert.equal(es256.jose, 'ES256');
    assert.equal(es256.publicKeyBytes.length, 64);

    const es384 = await generateDnssecKey('ES384');
    assert.equal(es384.algorithm, 14);
    assert.equal(es384.jose, 'ES384');
    assert.equal(es384.publicKeyBytes.length, 96);

    await assert.rejects(() => generateDnssecKey(8), /Unsupported algorithm/);
    await assert.rejects(() => generateDnssecKey('ES512'), /Unsupported algorithm/);
});

test('verifies an ES384 signature while the default is ES256', async () => {
    assert.equal(DEFAULT_ALGORITHM, 13);
    const key = await generateDnssecKey(14);
    const data = new TextEncoder().encode('{"alg":"ES384","payload":{"ok":true}}');
    const { signature } = await signCoveredData(
        buildRrsigHeader({
            rrtype: 1,
            algorithm: 'ES384',
            labels: 1,
            ttl: 600,
            inception: 1700000000,
            expiration: 1700003600,
            keyTag: 1,
            signerName: 'webmail.',
        }),
        [rrWire('webmail.', 1, 600, A_RDATA)],
        key.privateKey,
        key.algorithm
    );
    assert.equal(signature.length, 96);
    assert.equal(await verifyRawSignature(key.publicKeyBytes, signature, await covered(key, 'ES384'), 'ES384'), true);
    assert.equal(await verifyRawSignature(key.publicKeyBytes, signature, await covered(key, 'ES384'), 'ES256'), false);
    assert.equal(await verifyRawSignature(key.publicKeyBytes, signature, await covered(key, 'ES384'), 'ES512'), false);

    const es256 = await generateDnssecKey();
    const es256sig = await signOne(es256, 'ES256');
    assert.equal(es256sig.length, 64);
    assert.equal(await verifyRawSignature(es256.publicKeyBytes, es256sig, await covered(es256, 'ES256'), 13), true);
    assert.equal(await verifyRawSignature(es256.publicKeyBytes, es256sig, await covered(es256, 'ES256'), 14), false);
});

async function covered(key, algorithm) {
    const header = buildRrsigHeader({
        rrtype: 1,
        algorithm,
        labels: 1,
        ttl: 600,
        inception: 1700000000,
        expiration: 1700003600,
        keyTag: 1,
        signerName: 'webmail.',
    });
    const signed = await signCoveredData(header, [rrWire('webmail.', 1, 600, A_RDATA)], key.privateKey, algorithm);
    return signed.signedData;
}

async function signOne(key, algorithm) {
    const header = buildRrsigHeader({
        rrtype: 1,
        algorithm,
        labels: 1,
        ttl: 600,
        inception: 1700000000,
        expiration: 1700003600,
        keyTag: 1,
        signerName: 'webmail.',
    });
    const signed = await signCoveredData(header, [rrWire('webmail.', 1, 600, A_RDATA)], key.privateKey, algorithm);
    return signed.signature;
}

test('RRSIG verification accepts algorithm 13 and 14', async () => {
    for (const algorithm of [13, 14]) {
        const key = await generateDnssecKey(algorithm);
        const flags = 256;
        const keyRdata = dnskeyRdata(flags, key.publicKeyBytes, algorithm);
        const keyTag = calculateKeyTag(keyRdata);
        const parsedKey = parseDNSKEY(keyRdata);
        assert.equal(parsedKey.algorithm, algorithm);
        assert.equal(parsedKey.keyTag, keyTag);
        assert.equal(parsedKey.isZSK, true);
        assert.deepEqual(parsedKey.publicKey, key.publicKeyBytes);

        const header = buildRrsigHeader({
            rrtype: 1,
            algorithm,
            labels: 1,
            ttl: 600,
            inception: 1700000000,
            expiration: 1700003600,
            keyTag,
            signerName: 'webmail.',
        });
        const signed = await signCoveredData(
            header,
            [rrWire('webmail.', 1, 600, A_RDATA)],
            key.privateKey,
            algorithm
        );
        assert.equal(signed.signature.length, ALGORITHMS[algorithm].sigLen);

        const rrsig = parseRRSIG(signed.rrsigRdata);
        assert.equal(rrsig.algorithm, algorithm);
        assert.equal(rrsig.keyTag, keyTag);
        assert.equal(rrsig.signerName, 'webmail.');
        assert.equal(rrsig.signature.length, ALGORITHMS[algorithm].sigLen);

        const ok = await verifyRrset({
            rrsig,
            dnskey: parsedKey,
            records: [{ rdata: bytesToB64(A_RDATA) }],
            ownerName: 'webmail',
            rrtype: 1,
        });
        assert.equal(ok.valid, true, algorithmText(algorithm));

        const flipped = new Uint8Array(signed.signature);
        flipped[0] ^= 0xff;
        const badSig = parseRRSIG(signed.rrsigRdata);
        badSig.signature = flipped;
        const bad = await verifyRrset({
            rrsig: badSig,
            dnskey: parsedKey,
            records: [{ rdata: bytesToB64(A_RDATA) }],
            ownerName: 'webmail.',
            rrtype: 1,
        });
        assert.equal(bad.valid, false);
    }
});

test('an ES384 RRset still verifies when the default key algorithm is ES256', async () => {
    assert.equal(DEFAULT_ALGORITHM, 13);
    const key = await generateDnssecKey(DEFAULT_ALGORITHM);
    assert.equal(key.jose, 'ES256');

    const other = await generateDnssecKey(14);
    const header = buildRrsigHeader({
        rrtype: 1,
        algorithm: other.algorithm,
        labels: 1,
        ttl: 600,
        inception: 1700000000,
        expiration: 1700003600,
        keyTag: calculateKeyTag(dnskeyRdata(256, other.publicKeyBytes, 14)),
        signerName: 'webmail.',
    });
    const signed = await signCoveredData(
        header,
        [rrWire('webmail.', 1, 600, A_RDATA)],
        other.privateKey,
        14
    );
    const rrsig = parseRRSIG(bytesToB64(signed.rrsigRdata));
    const dnskey = parseDNSKEY(dnskeyRdata(256, other.publicKeyBytes, 'ES384'));
    const result = await verifyRrset({
        rrsig,
        dnskey,
        records: [{ rdata: A_RDATA }],
        ownerName: 'webmail.',
        rrtype: 1,
    });
    assert.equal(result.valid, true);
    assert.equal(rrsig.algorithm, 14);
    assert.equal(DEFAULT_ALGORITHM, 13);

    const mismatch = await verifyRrset({
        rrsig,
        dnskey: parseDNSKEY(dnskeyRdata(256, key.publicKeyBytes, 13)),
        records: [{ rdata: A_RDATA }],
        ownerName: 'webmail.',
        rrtype: 1,
    });
    assert.equal(mismatch.valid, false);
    assert.match(mismatch.detail, /does not match/);
});

test('verifyRrset rejects unsupported algorithms and wrong lengths', async () => {
    const key = await generateDnssecKey(13);
    const dnskey = parseDNSKEY(dnskeyRdata(257, key.publicKeyBytes, 13));
    const unsupported = await verifyRrset({
        rrsig: { algorithm: 8, signature: new Uint8Array(64), rrsigRdataNoSig: new Uint8Array(0), originalTTL: 600 },
        dnskey: { algorithm: 8, publicKey: key.publicKeyBytes },
        records: [],
        ownerName: 'webmail.',
        rrtype: 1,
    });
    assert.equal(unsupported.valid, false);
    assert.match(unsupported.detail, /Unsupported algorithm/);

    const shortSig = await verifyRrset({
        rrsig: {
            algorithm: 13,
            signature: new Uint8Array(96),
            rrsigRdataNoSig: new Uint8Array([1, 2]),
            originalTTL: 600,
        },
        dnskey,
        records: [{ rdata: A_RDATA }],
        ownerName: 'webmail.',
        rrtype: 1,
    });
    assert.equal(shortSig.valid, false);
    assert.match(shortSig.detail, /Signature length/);
});

test('DS digest type follows the DNSKEY algorithm', async () => {
    for (const algorithm of [13, 14]) {
        const key = await generateDnssecKey(algorithm);
        const rdata = dnskeyRdata(257, key.publicKeyBytes, algorithm);
        assert.equal(rdata[3], algorithm);
        const digest = await dsDigest(nameToWire('webmail.'), rdata, algorithm);
        assert.equal(digest.length, algorithm === 13 ? 32 : 48);
        const other = await dsDigest(nameToWire('webmail.'), rdata, algorithm === 13 ? 14 : 13);
        assert.notEqual(digest.length, other.length);
    }
    assert.throws(() => dnskeyRdata(257, new Uint8Array(64), 14), /does not match ES384/);
    assert.throws(() => dnskeyRdata(256, new Uint8Array(96), 'ES256'), /does not match ES256/);
});

test('pages default to ES256 and verify both algorithms', () => {
    const signer = fs.readFileSync(new URL('../htdocs/zy8nBizE.html', import.meta.url), 'utf8');
    const validator = fs.readFileSync(new URL('../htdocs/validator.html', import.meta.url), 'utf8');

    assert.match(signer, /<option value="13" selected>13 ECDSAP256SHA256 \(ES256\)<\/option>/);
    assert.match(signer, /<option value="14">14 ECDSAP384SHA384 \(ES384\)<\/option>/);
    assert.match(signer, /from '\.\/dnssec\.js'/);
    assert.match(signer, /generateDnssecKey\(alg\.id\)/);
    assert.match(signer, /algorithm: key\.algorithm/);
    assert.doesNotMatch(signer, /namedCurve:\s*'P-256'/);
    assert.doesNotMatch(signer, /hash:\s*'SHA-256'/);
    assert.doesNotMatch(signer, /rrsigHeader\[2\]\s*=\s*13/);

    assert.match(validator, /from '\.\/dnssec\.js'/);
    assert.match(validator, /verifyRrset\(/);
    assert.match(validator, /algorithm 13 \(ECDSAP256SHA256 \/ ES256/);
    assert.match(validator, /algorithm 14 \(ECDSAP384SHA384 \/ ES384/);
    assert.doesNotMatch(validator, /namedCurve:\s*'P-256'/);
    assert.doesNotMatch(validator, /ECDSA P-256/);
    assert.doesNotMatch(validator, /hash:\s*'SHA-256'/);
});
