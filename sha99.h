//
//  SHA-99 hardened password hashing tool, v3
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
//  SHA-99 v3 is a memory-hard password KDF built on SHA-256, following the
//  proven ROMix construction used by scrypt and Argon2:
//    - HMAC-SHA256 pepper support (server-side secret key)
//    - per-user salt (mandatory for production use)
//    - tunable time cost (iterations) and memory cost (KiB, power of two)
//    - self-describing storage strings: $sha99$v=3$i=...,m=...$salt$hash
//    - fail-closed random salt generation
//    - embedded regression test vectors (make test99)
//
//  Typical signup:
//      uint8_t salt[SHA99_SALT_BYTES], digest[SHA99_SIZE_BYTES];
//      char enc[SHA99_STR_MAX];
//      sha99_gen_salt(salt, sizeof(salt));
//      sha99_derive(pw, pw_len, salt, sizeof(salt),
//                   SHA99_RECOMMENDED_ITERATIONS, SHA99_RECOMMENDED_MEM_KB,
//                   pepper, pepper_len, digest);
//      sha99_str_encode(enc, sizeof(enc), salt, sizeof(salt),
//                       SHA99_RECOMMENDED_ITERATIONS,
//                       SHA99_RECOMMENDED_MEM_KB, digest);
//      ...store only 'enc' and the pepper outside the database...
//
//  Typical login:
//      if (0 == sha99_str_verify(pw, pw_len, pepper, pepper_len, stored)) ...
//
//  NOTE: reviewed standards (Argon2id via libsodium) remain the recommended
//  choice for production systems; SHA-99 is a self-contained alternative.
//

#ifndef SHA99_H_
#define SHA99_H_

#include <stddef.h>
#include <stdint.h>
#include "sha256.h"

#define SHA99_VERSION               (3u)
#define SHA99_SIZE_BYTES            SHA256_SIZE_BYTES
#define SHA99_SALT_BYTES            (16u)
#define SHA99_MAX_SALT_LEN          (1024u)
#define SHA99_MIN_ITERATIONS        (1u)
#define SHA99_MIN_MEM_KB            (1u)
#define SHA99_MAX_MEM_KB            (262144u)
#define SHA99_DEFAULT_SECURITY      (10000u)
#define SHA99_RECOMMENDED_ITERATIONS (200000u)
#define SHA99_RECOMMENDED_MEM_KB    (16384u)
#define SHA99_STR_MAX               (384)

#ifdef __cplusplus
extern "C"
{
#endif

typedef enum {
    SHA99_LIGHT    = 1,
    SHA99_STRONG   = 2,
    SHA99_PARANOID = 3
} sha99_type;

int sha99_derive(const void *pw, size_t pw_len,
                 const void *salt, size_t salt_len,
                 uint32_t iterations, uint32_t mem_kb,
                 const void *pepper, size_t pepper_len,
                 uint8_t *hash);

int sha99_derive_auto(const void *pw, size_t pw_len,
                      const void *salt, size_t salt_len,
                      sha99_type type, uint32_t security,
                      uint8_t *hash);

int sha99_verify_ex(const void *pw, size_t pw_len,
                    const void *salt, size_t salt_len,
                    uint32_t iterations, uint32_t mem_kb,
                    const void *pepper, size_t pepper_len,
                    const uint8_t *expected);

int sha99_verify(const void *pw, size_t pw_len,
                 const void *salt, size_t salt_len,
                 sha99_type type, uint32_t security,
                 const uint8_t *expected);

int sha99_str_encode(char *out, size_t out_cap,
                     const void *salt, size_t salt_len,
                     uint32_t iterations, uint32_t mem_kb,
                     const uint8_t *digest);

int sha99_str_verify(const void *pw, size_t pw_len,
                     const void *pepper, size_t pepper_len,
                     const char *encoded);

int sha99_str_needs_upgrade(const char *encoded,
                            uint32_t min_iterations, uint32_t min_mem_kb);

int sha99_gen_salt(uint8_t *salt, size_t salt_len);

#ifdef __cplusplus
}
#endif

#endif
