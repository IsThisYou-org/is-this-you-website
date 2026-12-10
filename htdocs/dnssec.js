// DNSSEC algorithms 13 (ECDSAP256SHA256 / ES256) and 14 (ECDSAP384SHA384 / ES384).
// Anything that creates a key or a signature defaults to algorithm 13.
// Verification accepts both. Any other algorithm is rejected.
// A signature is raw r||s: 64 bytes for ES256, 96 bytes for ES384.

export const DEFAULT_ALGORITHM = 13;

export const ALGORITHMS = {
    13: {
        id: 13,
        name: 'ECDSAP256SHA256',
        jose: 'ES256',
        curve: 'P-256',
        hash: 'SHA-256',
        coordLen: 32,
        pubLen: 64,
        sigLen: 64,
        dsDigest: 'SHA-256',
        dsDigestType: 2,
    },
    14: {
        id: 14,
        name: 'ECDSAP384SHA384',
        jose: 'ES384',
        curve: 'P-384',
        hash: 'SHA-384',
        coordLen: 48,
        pubLen: 96,
        sigLen: 96,
        dsDigest: 'SHA-384',
        dsDigestType: 4,
    },
};

export function algorithmById(id) {
    const n = (typeof id === 'string' && /^[0-9]+$/.test(id)) ? Number(id) : id;
    const alg = ALGORITHMS[n];
    if (!alg || n !== alg.id) {
        throw new Error('Unsupported algorithm: ' + id);
    }
    return alg;
}

export function algorithmByJose(jose) {
    if (jose === 'ES256') return ALGORITHMS[13];
    if (jose === 'ES384') return ALGORITHMS[14];
    throw new Error('Unsupported algorithm: ' + jose);
}

export function resolveAlgorithm(algorithm) {
    if (typeof algorithm === 'string' && algorithm.startsWith('ES')) return algorithmByJose(algorithm);
    return algorithmById(algorithm);
}

export function algorithmText(id) {
    const alg = ALGORITHMS[Number(id)];
    if (!alg || Number(id) !== alg.id) return String(id) + ' (unsupported)';
    return alg.id + ' (' + alg.name + ' / ' + alg.jose + ')';
}

export function b64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

export function bytesToB64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

export function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function nameToWire(name) {
    let normalized = name;
    if (!normalized.endsWith('.')) normalized += '.';
    const labels = normalized.split('.').filter(l => l.length > 0);
    const parts = [];
    for (const label of labels) {
        const lower = label.toLowerCase();
        parts.push(lower.length);
        for (let i = 0; i < lower.length; i++) parts.push(lower.charCodeAt(i));
    }
    parts.push(0);
    return new Uint8Array(parts);
}

export function calculateKeyTag(dnskeyRdata) {
    let ac = 0;
    for (let i = 0; i < dnskeyRdata.length; i++) {
        ac += (i & 1) ? dnskeyRdata[i] : dnskeyRdata[i] << 8;
    }
    ac += (ac >> 16) & 0xFFFF;
    return ac & 0xFFFF;
}

export function dnskeyRdata(flags, publicKeyBytes, algorithm) {
    const alg = resolveAlgorithm(algorithm);
    if (publicKeyBytes.length !== alg.pubLen) {
        throw new Error('Public key length ' + publicKeyBytes.length + ' does not match ' + alg.jose);
    }
    const rdata = new Uint8Array(4 + publicKeyBytes.length);
    const view = new DataView(rdata.buffer);
    view.setUint16(0, flags);
    rdata[2] = 3;
    rdata[3] = alg.id;
    rdata.set(publicKeyBytes, 4);
    return rdata;
}

export function parseRRSIG(rdata) {
    const bytes = typeof rdata === 'string' ? b64ToBytes(rdata) : rdata;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    const typeCovered = view.getUint16(0);
    const algorithm = bytes[2];
    const labels = bytes[3];
    const originalTTL = view.getUint32(4);
    const sigExpiration = view.getUint32(8);
    const sigInception = view.getUint32(12);
    const keyTag = view.getUint16(16);

    let offset = 18;
    let signerName = '';
    while (bytes[offset] !== 0) {
        const labelLen = bytes[offset];
        offset++;
        for (let i = 0; i < labelLen; i++) signerName += String.fromCharCode(bytes[offset + i]);
        offset += labelLen;
        signerName += '.';
    }
    offset++;

    const signature = bytes.slice(offset);
    const rrsigRdataNoSig = bytes.slice(0, offset);

    return {
        typeCovered,
        algorithm,
        labels,
        originalTTL,
        sigExpiration,
        sigInception,
        keyTag,
        signerName,
        signature,
        rrsigRdataNoSig,
        raw: bytes,
    };
}

export function parseDNSKEY(rdata) {
    const bytes = typeof rdata === 'string' ? b64ToBytes(rdata) : rdata;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    const flags = view.getUint16(0);
    const protocol = bytes[2];
    const algorithm = bytes[3];
    const publicKey = bytes.slice(4);
    const keyTag = calculateKeyTag(bytes);

    return {
        flags,
        protocol,
        algorithm,
        publicKey,
        keyTag,
        isKSK: (flags & 1) === 1,
        isZSK: (flags & 1) === 0,
        raw: bytes,
    };
}

export function rrWire(ownerName, rrtype, ttl, rdataBytes) {
    const ownerWire = nameToWire(ownerName);
    const wire = new Uint8Array(ownerWire.length + 10 + rdataBytes.length);
    const view = new DataView(wire.buffer);
    let offset = 0;
    wire.set(ownerWire, offset); offset += ownerWire.length;
    view.setUint16(offset, rrtype); offset += 2;
    view.setUint16(offset, 1); offset += 2;
    view.setUint32(offset, ttl); offset += 4;
    view.setUint16(offset, rdataBytes.length); offset += 2;
    wire.set(rdataBytes, offset);
    return wire;
}

export function buildSignedData(rrsig, rrset, ownerName, rrtype) {
    const sortedRRset = [...rrset].sort((a, b) => {
        const aBytes = typeof a.rdata === 'string' ? b64ToBytes(a.rdata) : a.rdata;
        const bBytes = typeof b.rdata === 'string' ? b64ToBytes(b.rdata) : b.rdata;
        for (let i = 0; i < Math.min(aBytes.length, bBytes.length); i++) {
            if (aBytes[i] !== bBytes[i]) return aBytes[i] - bBytes[i];
        }
        return aBytes.length - bBytes.length;
    });

    const rrWires = [];
    for (const rr of sortedRRset) {
        const rdataBytes = typeof rr.rdata === 'string' ? b64ToBytes(rr.rdata) : rr.rdata;
        rrWires.push(rrWire(ownerName, rrtype, rrsig.originalTTL, rdataBytes));
    }

    const totalLen = rrsig.rrsigRdataNoSig.length + rrWires.reduce((s, w) => s + w.length, 0);
    const signedData = new Uint8Array(totalLen);
    let offset = 0;
    signedData.set(rrsig.rrsigRdataNoSig, offset); offset += rrsig.rrsigRdataNoSig.length;
    for (const wire of rrWires) {
        signedData.set(wire, offset);
        offset += wire.length;
    }
    return signedData;
}

export function buildRrsigHeader({ rrtype, algorithm, labels, ttl, inception, expiration, keyTag, signerName }) {
    const alg = resolveAlgorithm(algorithm);
    const signerWire = nameToWire(signerName);
    const header = new Uint8Array(18 + signerWire.length);
    const view = new DataView(header.buffer);
    view.setUint16(0, rrtype);
    header[2] = alg.id;
    header[3] = labels;
    view.setUint32(4, ttl);
    view.setUint32(8, expiration);
    view.setUint32(12, inception);
    view.setUint16(16, keyTag);
    header.set(signerWire, 18);
    return header;
}

export async function generateDnssecKey(algorithm = DEFAULT_ALGORITHM) {
    const alg = resolveAlgorithm(algorithm);
    const pair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: alg.curve },
        true,
        ['sign', 'verify']
    );
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const publicKeyBytes = raw.slice(1);
    if (publicKeyBytes.length !== alg.pubLen) {
        throw new Error('Public key length ' + publicKeyBytes.length + ' does not match ' + alg.jose);
    }
    return {
        algorithm: alg.id,
        jose: alg.jose,
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        publicKeyBytes,
    };
}

export async function signDnssec(privateKey, data, algorithm) {
    const alg = resolveAlgorithm(algorithm);
    const signature = new Uint8Array(await crypto.subtle.sign(
        { name: 'ECDSA', hash: alg.hash },
        privateKey,
        data
    ));
    if (signature.length !== alg.sigLen) {
        throw new Error('Signature length ' + signature.length + ' does not match ' + alg.jose);
    }
    return signature;
}

export async function signCoveredData(header, rrWires, privateKey, algorithm) {
    const alg = resolveAlgorithm(algorithm);
    if (header[2] !== alg.id) {
        throw new Error('RRSIG algorithm ' + header[2] + ' does not match ' + alg.jose);
    }
    const totalLen = header.length + rrWires.reduce((s, w) => s + w.length, 0);
    const signedData = new Uint8Array(totalLen);
    let offset = 0;
    signedData.set(header, offset); offset += header.length;
    for (const wire of rrWires) {
        signedData.set(wire, offset);
        offset += wire.length;
    }
    const signature = await signDnssec(privateKey, signedData, alg.id);
    const rrsigRdata = new Uint8Array(header.length + signature.length);
    rrsigRdata.set(header, 0);
    rrsigRdata.set(signature, header.length);
    return { signature, rrsigRdata, signedData };
}

async function importDnssecPublicKey(publicKeyBytes, alg) {
    const uncompressed = new Uint8Array(1 + publicKeyBytes.length);
    uncompressed[0] = 0x04;
    uncompressed.set(publicKeyBytes, 1);
    return crypto.subtle.importKey(
        'raw',
        uncompressed,
        { name: 'ECDSA', namedCurve: alg.curve },
        true,
        ['verify']
    );
}

export async function verifyRawSignature(publicKeyBytes, signature, data, algorithm) {
    let alg;
    try {
        alg = resolveAlgorithm(algorithm);
    } catch {
        return false;
    }
    if (publicKeyBytes.length !== alg.pubLen || signature.length !== alg.sigLen) return false;
    try {
        const key = await importDnssecPublicKey(publicKeyBytes, alg);
        return await crypto.subtle.verify(
            { name: 'ECDSA', hash: alg.hash },
            key,
            signature,
            data
        );
    } catch {
        return false;
    }
}

export async function verifyRrset({ rrsig, dnskey, records, ownerName, rrtype }) {
    let alg;
    try {
        alg = algorithmById(rrsig.algorithm);
    } catch {
        return { valid: false, detail: 'Unsupported algorithm ' + rrsig.algorithm };
    }
    if (dnskey.algorithm !== alg.id) {
        return { valid: false, detail: 'DNSKEY algorithm does not match the RRSIG' };
    }
    if (dnskey.publicKey.length !== alg.pubLen) {
        return { valid: false, detail: 'Public key length does not match ' + alg.jose };
    }
    if (rrsig.signature.length !== alg.sigLen) {
        return { valid: false, detail: 'Signature length does not match ' + alg.jose };
    }
    const signedData = buildSignedData(rrsig, records, ownerName, rrtype);
    const valid = await verifyRawSignature(dnskey.publicKey, rrsig.signature, signedData, alg.id);
    return valid
        ? { valid: true, detail: '' }
        : { valid: false, detail: 'Signature check failed' };
}

export async function dsDigest(ownerWire, dnskeyRdataBytes, algorithm) {
    const alg = resolveAlgorithm(algorithm);
    const input = new Uint8Array(ownerWire.length + dnskeyRdataBytes.length);
    input.set(ownerWire, 0);
    input.set(dnskeyRdataBytes, ownerWire.length);
    return new Uint8Array(await crypto.subtle.digest(alg.dsDigest, input));
}
