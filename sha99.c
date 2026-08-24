//usr/bin/env clang -Ofast -Wall -Wextra -pedantic ${0} ${0%/*}/sha256.c -o ${0%%.c*} $* ;exit $?
//
//  SHA-99 hardened password hashing tool, v2
//
//  Copyright (c) 2010,2014 Literatecode, http://www.literatecode.com
//  Copyright (c) 2022 Ilia Levin (ilia@levin.sg)
//  Copyright (c) 2026 Mike Koci - EliseArt - https://elise-art.web.app
//  (SHA-99: memory-hard ROMix core, HMAC pepper, tooling, web port)
//
//  Permission to use, copy, modify, and distribute this software for any
//  purpose with or without fee is hereby granted, provided that the above
//  copyright notice and this permission notice appear in all copies.
//
//  THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
//  WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
//  MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
//  ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
//  WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
//  ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
//  OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
//

#include "sha99.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static uint32_t _mult(sha99_type type)
{
    switch (type) {
        case SHA99_STRONG:
            return 256u;
        case SHA99_PARANOID:
            return 4096u;
        case SHA99_LIGHT:
        default:
            return 1u;
    }
} // _mult

static uint32_t _memkb(sha99_type type)
{
    switch (type) {
        case SHA99_STRONG:
            return 1024u;
        case SHA99_PARANOID:
            return 8192u;
        case SHA99_LIGHT:
        default:
            return 64u;
    }
} // _memkb

static void _be32(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t) (v >> 24);
    out[1] = (uint8_t) (v >> 16);
    out[2] = (uint8_t) (v >> 8);
    out[3] = (uint8_t) (v);
} // _be32

static uint32_t _le32(const uint8_t *in)
{
    return ((uint32_t) in[0]) | ((uint32_t) in[1] << 8) |
           ((uint32_t) in[2] << 16) | ((uint32_t) in[3] << 24);
} // _le32

static void _wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *) p;

    while (n--) {
        *v++ = 0;
    }
} // _wipe

void _hmac_sha256(const uint8_t *key, size_t key_len,
                         const void *msg, size_t msg_len, uint8_t out[32])
{
    sha256_context ctx;
    uint8_t k[64];
    uint8_t pad[64];
    size_t i;

    memset(k, 0, sizeof(k));
    if ((key != NULL) && (key_len > 0)) {
        if (key_len > 64) {
            sha256(key, key_len, k);
        } else {
            memcpy(k, key, key_len);
        }
    }

    for (i = 0; i < 64; i++) {
        pad[i] = (uint8_t) (k[i] ^ 0x36);
    }
    sha256_init(&ctx);
    sha256_hash(&ctx, pad, 64);
    if ((msg != NULL) && (msg_len > 0)) {
        sha256_hash(&ctx, msg, msg_len);
    }
    sha256_done(&ctx, out);

    for (i = 0; i < 64; i++) {
        pad[i] = (uint8_t) (k[i] ^ 0x5c);
    }
    memcpy(k, pad, 64);
    memcpy(pad, out, 32);
    sha256_init(&ctx);
    sha256_hash(&ctx, k, 64);
    sha256_hash(&ctx, pad, 32);
    sha256_done(&ctx, out);

    _wipe(k, sizeof(k));
    _wipe(pad, sizeof(pad));
} // _hmac_sha256

static void _xor32(const uint8_t a[32], const uint8_t b[32], uint8_t out[32])
{
    for (uint32_t i = 0; i < 32; i++) {
        out[i] = (uint8_t) (a[i] ^ b[i]);
    }
} // _xor32

int sha99_derive(const void *pw, size_t pw_len,
                 const void *salt, size_t salt_len,
                 uint32_t iterations, uint32_t mem_kb,
                 const void *pepper, size_t pepper_len,
                 uint8_t *hash)
{
    sha256_context ctx;
    uint8_t pk[32];
    uint8_t cur[32];
    uint8_t fin[32];
    uint8_t buf[40];
    uint8_t *blocks;
    size_t nb;
    size_t i;
    size_t x;

    if ((pw == NULL) || (hash == NULL) || ((salt == NULL) && (salt_len > 0))) {
        return -1;
    }
    if ((salt_len > SHA99_MAX_SALT_LEN) ||
        (iterations < SHA99_MIN_ITERATIONS) ||
        (mem_kb < SHA99_MIN_MEM_KB) || (mem_kb > SHA99_MAX_MEM_KB) ||
        ((mem_kb & (mem_kb - 1u)) != 0u)) {
        return -2;
    }

    nb = ((size_t) mem_kb * 1024u) / 32u;
    blocks = (uint8_t *) calloc(nb, 32);
    if (blocks == NULL) {
        return -3;
    }

    _hmac_sha256((const uint8_t *) pepper, pepper_len, pw, pw_len, pk);

    sha256_init(&ctx);
    sha256_hash(&ctx, "SHA-99 v3", 9);
    _be32(buf, iterations);
    sha256_hash(&ctx, buf, 4);
    _be32(buf, mem_kb);
    sha256_hash(&ctx, buf, 4);
    _be32(buf, (uint32_t) salt_len);
    sha256_hash(&ctx, buf, 4);
    if (salt_len > 0) {
        sha256_hash(&ctx, salt, salt_len);
    }
    _be32(buf, (uint32_t) pepper_len);
    sha256_hash(&ctx, buf, 4);
    sha256_hash(&ctx, pk, 32);
    sha256_done(&ctx, cur);

    {
        uint8_t fb[36];

        memcpy(fb, cur, 32);
        for (i = 0; i < nb; i++) {
            _be32(fb + 32, (uint32_t) i);
            sha256(fb, sizeof(fb), blocks + (i * 32));
        }
        _wipe(fb, sizeof(fb));
    }

    memcpy(cur, blocks + ((nb - 1) * 32), 32);
    {
        uint8_t t[32];

        for (i = 0; i < iterations; i++) {
            x = (size_t) (_le32(cur) & (uint32_t) (nb - 1));
            _xor32(cur, blocks + (x * 32), t);
            sha256(t, 32, cur);
        }
        _wipe(t, sizeof(t));
    }

    sha256_init(&ctx);
    sha256_hash(&ctx, "SHA-99 fin", 10);
    sha256_hash(&ctx, cur, 32);
    sha256_hash(&ctx, blocks, 32);
    sha256_done(&ctx, fin);

    memcpy(hash, fin, 32);

    _wipe(fin, sizeof(fin));
    _wipe(cur, sizeof(cur));
    _wipe(pk, sizeof(pk));
    _wipe(blocks, nb * 32);
    free(blocks);

    return 0;
} // sha99_derive

int sha99_derive_auto(const void *pw, size_t pw_len,
                      const void *salt, size_t salt_len,
                      sha99_type type, uint32_t security,
                      uint8_t *hash)
{
    if (security == 0) {
        security = SHA99_DEFAULT_SECURITY;
    }

    return sha99_derive(pw, pw_len, salt, salt_len,
                        security * _mult(type), _memkb(type),
                        NULL, 0, hash);
} // sha99_derive_auto

int sha99_verify_ex(const void *pw, size_t pw_len,
                    const void *salt, size_t salt_len,
                    uint32_t iterations, uint32_t mem_kb,
                    const void *pepper, size_t pepper_len,
                    const uint8_t *expected)
{
    uint8_t h[SHA99_SIZE_BYTES];
    uint8_t d = 0;
    int rc;

    if ((pw == NULL) || (expected == NULL)) {
        return -1;
    }

    rc = sha99_derive(pw, pw_len, salt, salt_len, iterations, mem_kb,
                      pepper, pepper_len, h);
    if (rc != 0) {
        return rc;
    }

    for (size_t i = 0; i < SHA99_SIZE_BYTES; i++) {
        d |= (uint8_t) (h[i] ^ expected[i]);
    }
    _wipe(h, sizeof(h));

    return (d == 0) ? 0 : 1;
} // sha99_verify_ex

int sha99_verify(const void *pw, size_t pw_len,
                 const void *salt, size_t salt_len,
                 sha99_type type, uint32_t security,
                 const uint8_t *expected)
{
    if (security == 0) {
        security = SHA99_DEFAULT_SECURITY;
    }

    return sha99_verify_ex(pw, pw_len, salt, salt_len,
                           security * _mult(type), _memkb(type),
                           NULL, 0, expected);
} // sha99_verify

static const char _b64t[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t _b64_len(size_t n)
{
    return (((n + 2u) / 3u) * 4u);
} // _b64_len

static int _b64_encode(const uint8_t *in, size_t n, char *out)
{
    size_t i;
    size_t o = 0;
    size_t chunks = n / 3;
    size_t rem = n % 3;
    uint32_t v;

    for (i = 0; i < chunks; i++) {
        v = ((uint32_t) in[i * 3] << 16) | ((uint32_t) in[(i * 3) + 1] << 8) |
            (uint32_t) in[(i * 3) + 2];
        out[o++] = _b64t[(v >> 18) & 63];
        out[o++] = _b64t[(v >> 12) & 63];
        out[o++] = _b64t[(v >> 6) & 63];
        out[o++] = _b64t[v & 63];
    }

    if (rem == 1) {
        v = (uint32_t) in[chunks * 3] << 16;
        out[o++] = _b64t[(v >> 18) & 63];
        out[o++] = _b64t[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2) {
        v = ((uint32_t) in[chunks * 3] << 16) |
            ((uint32_t) in[(chunks * 3) + 1] << 8);
        out[o++] = _b64t[(v >> 18) & 63];
        out[o++] = _b64t[(v >> 12) & 63];
        out[o++] = _b64t[(v >> 6) & 63];
        out[o++] = '=';
    }

    out[o] = '\0';

    return (int) o;
} // _b64_encode

static int _b64_val(char c)
{
    const char *p = strchr(_b64t, c);

    if ((p == NULL) || (c == '\0')) {
        return -1;
    }
    return (int) (p - _b64t);
} // _b64_val

static int _b64_decode(const char *in, size_t n, uint8_t *out, size_t out_cap,
                       size_t *out_len)
{
    uint32_t acc = 0;
    uint32_t bits = 0;
    size_t o = 0;
    size_t eq = 0;

    if ((n == 0) || ((n % 4) != 0)) {
        return -1;
    }

    for (size_t i = 0; i < n; i++) {
        char c = in[i];

        if (c == '=') {
            if (++eq > 2) {
                return -1;
            }
            continue;
        }
        if (eq > 0) {
            return -1;
        }
        int v = _b64_val(c);
        if (v < 0) {
            return -1;
        }
        acc = (acc << 6) | (uint32_t) v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_cap) {
                return -1;
            }
            out[o++] = (uint8_t) (acc >> bits);
        }
    }

    *out_len = o;
    return 0;
} // _b64_decode

int sha99_str_encode(char *out, size_t out_cap,
                     const void *salt, size_t salt_len,
                     uint32_t iterations, uint32_t mem_kb,
                     const uint8_t *digest)
{
    int n;
    size_t need;
    char sb[1400];
    char db[64];

    if ((out == NULL) || (digest == NULL) ||
        ((salt == NULL) && (salt_len > 0)) || (salt_len > SHA99_MAX_SALT_LEN)) {
        return -1;
    }

    need = 24 + _b64_len(salt_len) + _b64_len(SHA99_SIZE_BYTES) + 24;
    if (out_cap < need) {
        return -2;
    }

    _b64_encode((const uint8_t *) salt, salt_len, sb);
    _b64_encode(digest, SHA99_SIZE_BYTES, db);

    n = snprintf(out, out_cap, "$sha99$v=%u$i=%u,m=%u$%s$%s",
                 SHA99_VERSION, iterations, mem_kb, sb, db);
    _wipe(sb, sizeof(sb));
    _wipe(db, sizeof(db));

    return (n > 0) ? n : -1;
} // sha99_str_encode

static int _parse_u32(const char **p, uint32_t *out)
{
    const char *s = *p;
    uint64_t v = 0;

    while ((*s >= '0') && (*s <= '9')) {
        v = (v * 10u) + (uint64_t) (*s - '0');
        if (v > 0xffffffffull) {
            return -1;
        }
        s++;
    }
    if (s == *p) {
        return -1;
    }

    *out = (uint32_t) v;
    *p = s;
    return 0;
} // _parse_u32

struct sha99_parsed {
    uint32_t ver;
    uint32_t iter;
    uint32_t mem;
    uint8_t salt[SHA99_MAX_SALT_LEN];
    size_t salt_len;
    uint8_t digest[SHA99_SIZE_BYTES];
};

static int _sha99_str_parse(const char *encoded, struct sha99_parsed *pp)
{
    const char *p = encoded;
    const char *dollar;
    size_t seg;
    size_t dec_len;

    memset(pp, 0, sizeof(*pp));

    if (strncmp(p, "$sha99$v=", 9) != 0) {
        return -1;
    }
    p += 9;
    if ((_parse_u32(&p, &pp->ver) != 0) || (pp->ver != SHA99_VERSION)) {
        return -1;
    }
    if (strncmp(p, "$i=", 3) != 0) {
        return -1;
    }
    p += 3;
    if (_parse_u32(&p, &pp->iter) != 0) {
        return -1;
    }
    if (*p++ != ',') {
        return -1;
    }
    if (strncmp(p, "m=", 2) != 0) {
        return -1;
    }
    p += 2;
    if (_parse_u32(&p, &pp->mem) != 0) {
        return -1;
    }
    if (*p++ != '$') {
        return -1;
    }

    dollar = strchr(p, '$');
    if (dollar == NULL) {
        return -1;
    }
    seg = (size_t) (dollar - p);
    if (_b64_decode(p, seg, pp->salt, sizeof(pp->salt), &dec_len) != 0) {
        return -1;
    }
    if ((dec_len == 0) || (dec_len > SHA99_MAX_SALT_LEN)) {
        return -1;
    }
    pp->salt_len = dec_len;
    p = dollar + 1;

    dollar = strchr(p, '$');
    if (dollar != NULL) {
        return -1;
    }
    seg = strlen(p);
    if (_b64_decode(p, seg, pp->digest, sizeof(pp->digest), &dec_len) != 0) {
        return -1;
    }
    if (dec_len != SHA99_SIZE_BYTES) {
        return -1;
    }

    return 0;
} // _sha99_str_parse

int sha99_str_verify(const void *pw, size_t pw_len,
                     const void *pepper, size_t pepper_len,
                     const char *encoded)
{
    struct sha99_parsed pd;
    int rc;

    if ((pw == NULL) || (encoded == NULL)) {
        return -1;
    }
    if (_sha99_str_parse(encoded, &pd) != 0) {
        return -2;
    }

    rc = sha99_verify_ex(pw, pw_len, pd.salt, pd.salt_len,
                         pd.iter, pd.mem, pepper, pepper_len, pd.digest);
    _wipe(pd.salt, sizeof(pd.salt));
    _wipe(pd.digest, sizeof(pd.digest));

    return rc;
} // sha99_str_verify

int sha99_str_needs_upgrade(const char *encoded,
                            uint32_t min_iterations, uint32_t min_mem_kb)
{
    struct sha99_parsed pd;

    if (encoded == NULL) {
        return -1;
    }
    if (_sha99_str_parse(encoded, &pd) != 0) {
        return -2;
    }

    return ((pd.iter < min_iterations) || (pd.mem < min_mem_kb)) ? 1 : 0;
} // sha99_str_needs_upgrade

int sha99_gen_salt(uint8_t *salt, size_t salt_len)
{
    FILE *f;
    size_t got;

    if ((salt == NULL) || (salt_len == 0) || (salt_len > SHA99_MAX_SALT_LEN)) {
        return -1;
    }

    f = fopen("/dev/urandom", "rb");
    if (f == NULL) {
        _wipe(salt, salt_len);
        return -2;
    }
    got = fread(salt, 1, salt_len, f);
    fclose(f);
    if (got != salt_len) {
        _wipe(salt, salt_len);
        return -2;
    }

    return 0;
} // sha99_gen_salt

#if 0
#pragma mark - Self Test
#endif
#ifdef SHA99_SELF_TEST__
#include <stdio.h>

static int _hexval(char c)
{
    if ((c >= '0') && (c <= '9')) return c - '0';
    if ((c >= 'a') && (c <= 'f')) return c - 'a' + 10;
    return -1;
} // _hexval

static void _unhex(const char *hex, uint8_t *out)
{
    while (*hex != '\0') {
        *out = (uint8_t) ((_hexval(hex[0]) << 4) | _hexval(hex[1]));
        out++;
        hex += 2;
    }
} // _unhex

static int _check_vec(const char *name, const char *hexvec,
                      const void *pw, size_t pw_len,
                      const void *salt, size_t salt_len,
                      uint32_t iters, uint32_t mem_kb,
                      const void *pepper, size_t pepper_len)
{
    uint8_t want[32];
    uint8_t got[32];

    _unhex(hexvec, want);
    if (sha99_derive(pw, pw_len, salt, salt_len, iters, mem_kb,
                     pepper, pepper_len, got) != 0) {
        printf("%s: DERIVE ERROR\n", name);
        return 1;
    }
    if (memcmp(want, got, 32) != 0) {
        printf("%s: MISMATCH\n  want: ", name);
        for (size_t j = 0; j < 32; j++) printf("%02x", want[j]);
        printf("\n  got:  ");
        for (size_t j = 0; j < 32; j++) printf("%02x", got[j]);
        printf("\n");
        return 1;
    }
    printf("%s: ok\n", name);
    return 0;
} // _check_vec

static int _check_hmac(const char *name, const char *hexvec,
                       const void *key, size_t key_len,
                       const void *msg, size_t msg_len)
{
    uint8_t want[32];
    uint8_t got[32];

    _unhex(hexvec, want);
    _hmac_sha256((const uint8_t *) key, key_len, msg, msg_len, got);
    if (memcmp(want, got, 32) != 0) {
        printf("%s: MISMATCH\n", name);
        return 1;
    }
    printf("%s: ok\n", name);
    return 0;
} // _check_hmac

int main(void)
{
    const char *pw = "userpassword";
    const char *bad = "userpassw0rd";
    const char *salt = "0123456789abcdef";
    const char *alt_salt = "fedcba9876543210";
    const char *pepper = "server-side-secret";
    const char *vec1 = "e07d8e8fcbd0f19367537e8b1cee4fb351fc6636fdc009ceb07e2e89493a7241";
    const char *vec2 = "6f8dd9c6b6267d4ed0c2f19ea5c6b136b5c727807641c85015fc67ea837e5b46";
    const char *vec3 = "abc4ef76a9439776143b9c9ab54db92230cd3eab6c1109109ff03336e0a7acd0";
    const char *vec4 = "3993bb9bd5c7237fc0c3b23035f8f4ac058ec7474f03ca24ad991f276b36bf05";
    const char *vec5 = "1e2b05e4ff700650572f93788dd77c2ca2204cab05bd05e5154018d1d46d6751";
    const char *vec6 = "7cac7e43d160fba92121a5417bfac5083e5f7933b8919434527030a8611548df";
    const char *hmac1 = "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8";
    const char *hmac2 = "3604c9689d1afbfe4077ac38c40d33210758b112845d4bf5a2771d3f340b8add";
    uint8_t a[SHA99_SIZE_BYTES], b[SHA99_SIZE_BYTES];
    uint8_t c[SHA99_SIZE_BYTES], d[SHA99_SIZE_BYTES];
    uint8_t e[SHA99_SIZE_BYTES], f[SHA99_SIZE_BYTES];
    uint8_t rs1[SHA99_SALT_BYTES], rs2[SHA99_SALT_BYTES];
    char enc[SHA99_STR_MAX];
    int fail = 0;
    int rc;

    printf("SHA-99 v%u self test\n\n", SHA99_VERSION);

    fail |= _check_vec("vector-1 (no pepper)", vec1,
                       pw, strlen(pw), salt, strlen(salt), 1000, 64, NULL, 0);
    fail |= _check_vec("vector-2 (peppered)", vec2,
                       pw, strlen(pw), salt, strlen(salt), 1000, 64,
                       pepper, strlen(pepper));
    fail |= _check_vec("vector-3 (more memory)", vec3,
                       pw, strlen(pw), salt, strlen(salt), 1000, 128, NULL, 0);
    fail |= _check_vec("vector-4 (empty password)", vec4,
                       "", 0, salt, strlen(salt), 100, 1024, NULL, 0);
    fail |= _check_vec("vector-5 (long pepper)", vec5,
                       pw, strlen(pw), salt, strlen(salt), 100, 1024,
                       "0123456789012345678901234567890123456789012345678901234567890123456789X", 71);
    fail |= _check_vec("vector-6 (minimum work)", vec6,
                       pw, strlen(pw), salt, strlen(salt), 1, 1024, NULL, 0);
    fail |= _check_hmac("hmac-1 (rfc-style)", hmac1,
                        "key", 3,
                        "The quick brown fox jumps over the lazy dog", 43);
    fail |= _check_hmac("hmac-2 (long key)", hmac2,
                        "0123456789012345678901234567890123456789012345678901234567890123456789X", 71,
                        "long-key case", 13);

    rc = sha99_derive(pw, strlen(pw), salt, strlen(salt), 1000, 1024, NULL, 0, b);
    fail |= (rc != 0);
    rc = sha99_derive(pw, strlen(pw), salt, strlen(salt), 1000, 1024, NULL, 0, c);
    fail |= !(rc == 0 && memcmp(b, c, 32) == 0);

    sha99_derive(pw, strlen(pw), salt, strlen(salt), 2000, 1024, NULL, 0, d);
    sha99_derive(pw, strlen(pw), salt, strlen(salt), 1000, 2048, NULL, 0, e);
    sha99_derive(pw, strlen(pw), alt_salt, strlen(alt_salt), 1000, 1024, NULL, 0, f);
    fail |= !(memcmp(b, d, 32) != 0);
    fail |= !(memcmp(b, e, 32) != 0);
    fail |= !(memcmp(b, f, 32) != 0);

    rc = sha99_derive(pw, strlen(pw), salt, strlen(salt), 1000, 1024,
                      pepper, strlen(pepper), d);
    fail |= !(rc == 0 && memcmp(b, d, 32) != 0);

    fail |= (sha99_verify_ex(pw, strlen(pw), salt, strlen(salt), 1000, 1024,
                             NULL, 0, b) != 0);
    fail |= (sha99_verify_ex(bad, strlen(bad), salt, strlen(salt), 1000, 1024,
                             NULL, 0, b) != 1);
    fail |= (sha99_verify_ex(pw, strlen(pw), salt, strlen(salt), 1000, 1024,
                             pepper, strlen(pepper), b) != 1);

    fail |= (sha99_derive(NULL, 0, salt, 16, 1000, 1024, NULL, 0, a) != -1);
    fail |= (sha99_derive(pw, strlen(pw), NULL, 0, 1000, 1024, NULL, 0, a) != 0);
    fail |= (sha99_derive(pw, strlen(pw), NULL, 5, 1000, 1024, NULL, 0, a) != -1);
    fail |= (sha99_derive(pw, strlen(pw), salt, 16, 0, 1024, NULL, 0, a) != -2);
    fail |= (sha99_derive(pw, strlen(pw), salt, 16, 1000, 999999, NULL, 0, a) != -2);
    fail |= (sha99_derive(pw, strlen(pw), salt, 16, 1000, 1000, NULL, 0, a) != -2);

    rc = sha99_str_encode(enc, sizeof(enc), salt, strlen(salt), 1000, 1024, b);
    printf("\nencoded: %s\n", enc);
    fail |= (rc <= 0);
    fail |= (sha99_str_verify(pw, strlen(pw), NULL, 0, enc) != 0);
    fail |= (sha99_str_verify(bad, strlen(bad), NULL, 0, enc) != 1);
    fail |= (sha99_str_verify(pw, strlen(pw), pepper, strlen(pepper), enc) != 1);
    enc[strlen(enc) - 2] ^= 0x21;
    fail |= (sha99_str_verify(pw, strlen(pw), NULL, 0, enc) != 1);

    fail |= (sha99_str_needs_upgrade("$sha99$v=3$i=500,m=64$MDEyMzQ1Njc4OWFiY2RlZg==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                     1000, 64) != 1);
    fail |= (sha99_str_needs_upgrade("$sha99$v=3$i=5000,m=640$MDEyMzQ1Njc4OWFiY2RlZg==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                     1000, 64) != 0);
    fail |= (sha99_str_needs_upgrade("garbage", 1000, 64) != -2);

    fail |= (sha99_gen_salt(rs1, sizeof(rs1)) != 0);
    fail |= (sha99_gen_salt(rs2, sizeof(rs2)) != 0);
    fail |= !(memcmp(rs1, rs2, sizeof(rs1)) != 0);
    fail |= (sha99_gen_salt(rs1, 0) != -1);

    printf("\n%s\n", (fail == 0) ? "ALL TESTS PASSED" : "TESTS FAILED");

    return fail;
} // main

#elif defined(SHA99_BENCH__)
#include <stdio.h>
#include <time.h>

int main(void)
{
    const char *pw = "benchmark-password";
    const char *salt = "benchsalt123456";
    uint8_t d[SHA99_SIZE_BYTES];
    clock_t t0;
    double secs;
    double work;

    printf("SHA-99 v%u benchmark (i=%u, m=%u KiB)\n", SHA99_VERSION,
           SHA99_RECOMMENDED_ITERATIONS, SHA99_RECOMMENDED_MEM_KB);

    t0 = clock();
    if (sha99_derive(pw, strlen(pw), salt, strlen(salt),
                     SHA99_RECOMMENDED_ITERATIONS, SHA99_RECOMMENDED_MEM_KB,
                     NULL, 0, d) != 0) {
        printf("derive failed\n");
        return 1;
    }
    secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
    work = ((double) SHA99_RECOMMENDED_MEM_KB * 1024.0 / 32.0) +
           (double) SHA99_RECOMMENDED_ITERATIONS;

    printf("derive time : %.3f s\n", secs);
    printf("sha256 ops  : %.0f (%.1f M/s)\n", work, work / secs / 1000000.0);
    printf("logins/core/s at these settings: %.1f\n", 1.0 / secs);

    return 0;
} // main

#endif // def SHA99_SELF_TEST__

#ifdef __cplusplus
}
#endif
