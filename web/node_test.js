// Node parity tests: web/sha99.js must match the C implementation's vectors.
const assert = require('assert');
const s = require('./sha99.js');

let passed = 0;
function ok(name, cond) {
    if (!cond) {
        console.error('FAIL: ' + name);
        process.exitCode = 1;
    } else {
        passed++;
        console.log('ok: ' + name);
    }
}

// SHA-256 primitive sanity
ok('sha256("")', s.bytesToHex(s.sha256('')) ===
   'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
ok('sha256("abc")', s.bytesToHex(s.sha256('abc')) ===
   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

// HMAC KATs (same values embedded in sha99.c)
ok('hmac-1', s.bytesToHex(s.hmac('key',
   'The quick brown fox jumps over the lazy dog')) ===
   'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');
ok('hmac-2', s.bytesToHex(s.hmac(
   '0123456789012345678901234567890123456789012345678901234567890123456789X',
   'long-key case')) ===
   '3604c9689d1afbfe4077ac38c40d33210758b112845d4bf5a2771d3f340b8add');

// SHA-99 derive KATs (identical constants live in sha99.c)
const VEC = [
    ['vector-1 no-pepper',  'userpassword', '0123456789abcdef', 1000, 64,
     null,
     'e07d8e8fcbd0f19367537e8b1cee4fb351fc6636fdc009ceb07e2e89493a7241'],
    ['vector-2 peppered',   'userpassword', '0123456789abcdef', 1000, 64,
     'server-side-secret',
     '6f8dd9c6b6267d4ed0c2f19ea5c6b136b5c727807641c85015fc67ea837e5b46'],
    ['vector-3 more-mem',   'userpassword', '0123456789abcdef', 1000, 128,
     null,
     'abc4ef76a9439776143b9c9ab54db92230cd3eab6c1109109ff03336e0a7acd0'],
    ['vector-4 empty-pw',   '',             '0123456789abcdef', 100, 1024,
     null,
     '3993bb9bd5c7237fc0c3b23035f8f4ac058ec7474f03ca24ad991f276b36bf05'],
    ['vector-5 long-pepper','userpassword', '0123456789abcdef', 100, 1024,
     '0123456789012345678901234567890123456789012345678901234567890123456789X',
     '1e2b05e4ff700650572f93788dd77c2ca2204cab05bd05e5154018d1d46d6751'],
    ['vector-6 min-work',   'userpassword', '0123456789abcdef', 1, 1024,
     null,
     '7cac7e43d160fba92121a5417bfac5083e5f7933b8919434527030a8611548df']
];

for (const [name, pw, salt, iters, mem, pepper, want] of VEC) {
    const got = s.bytesToHex(s.derive(pw, undefined, salt, salt.length,
                                      iters, mem, pepper || '',
                                      pepper ? pepper.length : 0));
    ok(name + ' == C vector', got === want);
}

// Round-trip: encode -> verify -> tamper reject
const digest = s.derive('userpassword', undefined, '0123456789abcdef', 16,
                        500, 1024, '', 0);
const enc = s.strEncode(s.hexToBytes('30313233343536373839616263646566'),
                        500, 1024, digest);
ok('encoded format', /^\$sha99\$v=3\$i=500,m=1024\$[A-Za-z0-9+/]+={0,2}\$[A-Za-z0-9+/]+={0,2}$/.test(enc));
ok('verify correct', s.strVerify('userpassword', '', enc) === 0);
ok('verify wrong pw rejects', s.strVerify('wrong', '', enc) === 1);
const tam = enc.slice(0, enc.length - 3) +
            String.fromCharCode(enc.charCodeAt(enc.length - 2) + 1) +
            enc.slice(enc.length - 2);
ok('tampered string rejects', (() => {
    try { return s.strVerify('userpassword', '', tam) === 1; }
    catch (e) { return true; }
})());
ok('needs upgrade true', s.needsUpgrade(
   '$sha99$v=3$i=500,m=1024$MDEyMzQ1Njc4OWFiY2RlZg==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
   1000, 1024) === 1);

console.log('\n' + (process.exitCode ? 'SOME TESTS FAILED' :
        'ALL ' + passed + ' PARITY TESTS PASSED'));
