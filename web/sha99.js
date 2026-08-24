// Copyright (c) 2026 Mike Koci - EliseArt - https://elise-art.web.app
// SHA-99 v3 JavaScript port — mirrors sha99.c / sha256.c byte-for-byte.
// Exposed as window.sha99lib in browsers, module.exports in Node.
(function (root, factory) {
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = factory();
    } else {
        root.sha99lib = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';
    const VERSION = 3;
    const SIZE_BYTES = 32;
    const MAX_SALT_LEN = 1024;
    const MIN_ITERATIONS = 1;
    const MIN_MEM_KB = 1;
    const MAX_MEM_KB = 262144;
    const K = new Int32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    function sha256(msg) {
        msg = toBytes(msg);
        const l = msg.length;
        const total = Math.ceil((l + 9) / 64) * 64;
        const m = new Uint8Array(total);
        m.set(msg);
        m[l] = 0x80;
        const dv = new DataView(m.buffer);
        dv.setUint32(total - 8, Math.floor(l / 536870912));
        dv.setUint32(total - 4, (l << 3) >>> 0);
        const H = new Int32Array([
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]);
        const w = new Int32Array(64);
        for (let off = 0; off < total; off += 64) {
            for (let i = 0; i < 16; i++) {
                w[i] = dv.getInt32(off + i * 4);
            }
            for (let i = 16; i < 64; i++) {
                const x = w[i - 15], y = w[i - 2];
                const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
                const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
            }
            let a = H[0], b = H[1], c = H[2], d = H[3];
            let e = H[4], f = H[5], g = H[6], h = H[7];
            for (let i = 0; i < 64; i++) {
                const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
                const ch = (e & f) ^ (~e & g);
                const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
                const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
                const mj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + mj) | 0;
                h = g; g = f; f = e; e = (d + t1) | 0;
                d = c; c = b; b = a; a = (t1 + t2) | 0;
            }
            H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
            H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
            H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
            H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
        }
        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) {
            odv.setInt32(i * 4, H[i]);
        }
        return out;
    }
    function concat() {
        let n = 0;
        for (let i = 0; i < arguments.length; i++) {
            n += arguments[i].length;
        }
        const out = new Uint8Array(n);
        let o = 0;
        for (let i = 0; i < arguments.length; i++) {
            out.set(arguments[i], o);
            o += arguments[i].length;
        }
        return out;
    }
    function be32(v) {
        const out = new Uint8Array(4);
        out[0] = (v >>> 24) & 0xff;
        out[1] = (v >>> 16) & 0xff;
        out[2] = (v >>> 8) & 0xff;
        out[3] = v & 0xff;
        return out;
    }
    function hmac(key, msg) {
        key = toBytes(key);
        msg = toBytes(msg);
        if (key.length > 64) {
            key = sha256(key);
        }
        const k = new Uint8Array(64);
        k.set(key);
        const ipad = new Uint8Array(64);
        const opad = new Uint8Array(64);
        for (let i = 0; i < 64; i++) {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }
        return sha256(concat(opad, sha256(concat(ipad, msg))));
    }
    function xor32(a, b) {
        const out = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
            out[i] = a[i] ^ b[i];
        }
        return out;
    }
    function sha99Derive(pw, pwLen, salt, saltLen, iterations, memKb, pepper, pepperLen) {
        pw = toBytes(pw).subarray(0, pwLen === undefined ? pw.length : pwLen);
        salt = toBytes(salt);
        pepper = toBytes(pepper);
        if (pwLen === undefined) pwLen = pw.length;
        if (saltLen === undefined) saltLen = salt.length;
        if (pepperLen === undefined) pepperLen = pepper.length;
        salt = salt.subarray(0, saltLen);
        pepper = pepper.subarray(0, pepperLen);
        if (salt === null && saltLen > 0) throw new Error('null salt');
        if (saltLen > MAX_SALT_LEN ||
            iterations < MIN_ITERATIONS ||
            memKb < MIN_MEM_KB || memKb > MAX_MEM_KB ||
            ((memKb & (memKb - 1)) !== 0)) {
            throw new Error('invalid parameters');
        }
        const nb = Math.floor((memKb * 1024) / 32);
        const pk = hmac(pepper, pw);
        let cur = sha256(concat(
            ascii('SHA-99 v3'), be32(iterations), be32(memKb),
            be32(saltLen), salt, be32(pepperLen), pk));
        const V = new Array(nb);
        for (let i = 0; i < nb; i++) {
            V[i] = sha256(concat(cur, be32(i)));
        }
        cur = V[nb - 1];
        const mask = nb - 1;
        for (let i = 0; i < iterations; i++) {
            const j = ((cur[0] | (cur[1] << 8) | (cur[2] << 16) |
                        ((cur[3] << 24) >>> 0)) >>> 0) & mask;
            cur = sha256(xor32(cur, V[j]));
        }
        return sha256(concat(ascii('SHA-99 fin'), cur, V[0]));
    }
    function ascii(s) {
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) {
            out[i] = s.charCodeAt(i) & 0xff;
        }
        return out;
    }
    function toBytes(x) {
        if (x instanceof Uint8Array) return x;
        if (typeof x === 'string') return ascii(x);
        if (x === null || x === undefined) return new Uint8Array(0);
        throw new Error('unsupported input');
    }
    const B64T = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    function b64encode(bytes) {
        let out = '';
        const n = bytes.length;
        let i = 0;
        for (; i + 2 < n; i += 3) {
            const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
            out += B64T[(v >> 18) & 63] + B64T[(v >> 12) & 63] +
                   B64T[(v >> 6) & 63] + B64T[v & 63];
        }
        if (i + 1 === n) {
            const v = bytes[i] << 16;
            out += B64T[(v >> 18) & 63] + B64T[(v >> 12) & 63] + '==';
        } else if (i + 2 === n) {
            const v = (bytes[i] << 16) | (bytes[i + 1] << 8);
            out += B64T[(v >> 18) & 63] + B64T[(v >> 12) & 63] +
                   B64T[(v >> 6) & 63] + '=';
        }
        return out;
    }
    function b64decode(s) {
        if (s.length === 0 || s.length % 4 !== 0) throw new Error('bad base64');
        const eq = s.endsWith('==') ? 2 : (s.endsWith('=') ? 1 : 0);
        const out = [];
        let acc = 0, bits = 0;
        for (let i = 0; i < s.length - eq; i++) {
            const v = B64T.indexOf(s[i]);
            if (v < 0) throw new Error('bad base64 char');
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push((acc >>> bits) & 0xff);
            }
        }
        return new Uint8Array(out);
    }
    function hexToBytes(hex) {
        if (hex.length % 2 !== 0) throw new Error('bad hex');
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(hex.substr(i * 2, 2), 16);
        }
        return out;
    }
    function bytesToHex(bytes) {
        let s = '';
        for (let i = 0; i < bytes.length; i++) {
            s += bytes[i].toString(16).padStart(2, '0');
        }
        return s;
    }
    function strEncode(saltBytes, iterations, memKb, digest) {
        return '$sha99$v=' + VERSION +
               '$i=' + iterations + ',m=' + memKb +
               '$' + b64encode(saltBytes) +
               '$' + b64encode(digest);
    }
    function strParse(encoded) {
        const m = /^\$sha99\$v=(\d+)\$i=(\d+),m=(\d+)\$([A-Za-z0-9+/]+={0,2})\$([A-Za-z0-9+/]+={0,2})$/.exec(encoded);
        if (!m) throw new Error('bad encoding');
        const ver = parseInt(m[1], 10);
        if (ver !== VERSION) throw new Error('unsupported version');
        const iter = parseInt(m[2], 10);
        const mem = parseInt(m[3], 10);
        const salt = b64decode(m[4]);
        const digest = b64decode(m[5]);
        if (salt.length === 0 || salt.length > MAX_SALT_LEN) {
            throw new Error('bad salt length');
        }
        if (digest.length !== SIZE_BYTES) throw new Error('bad digest length');
        return { iter: iter, mem: mem, salt: salt, digest: digest };
    }
    function strVerify(pw, pepper, encoded) {
        const p = strParse(encoded);
        const got = sha99Derive(pw, undefined, p.salt, p.salt.length,
                                p.iter, p.mem,
                                toBytes(pepper), pepper === null ? 0 : undefined);
        let d = 0;
        for (let i = 0; i < SIZE_BYTES; i++) {
            d |= got[i] ^ p.digest[i];
        }
        return d === 0 ? 0 : 1;
    }
    function needsUpgrade(encoded, minIter, minMemKb) {
        const p = strParse(encoded);
        return (p.iter < minIter || p.mem < minMemKb) ? 1 : 0;
    }
    function genSalt(len) {
        len = len || 16;
        const out = new Uint8Array(len);
        if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
            crypto.getRandomValues(out);
        } else {
            for (let i = 0; i < len; i++) {
                out[i] = Math.floor(Math.random() * 256);
            }
        }
        return out;
    }
    return {
        VERSION: VERSION,
        SIZE_BYTES: SIZE_BYTES,
        MAX_SALT_LEN: MAX_SALT_LEN,
        MAX_MEM_KB: MAX_MEM_KB,
        sha256: sha256,
        hmac: hmac,
        derive: sha99Derive,
        strEncode: strEncode,
        strParse: strParse,
        strVerify: strVerify,
        needsUpgrade: needsUpgrade,
        genSalt: genSalt,
        hexToBytes: hexToBytes,
        bytesToHex: bytesToHex,
        b64encode: b64encode,
        b64decode: b64decode
    };
}));
