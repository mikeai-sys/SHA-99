//usr/bin/env clang -fsanitize=fuzzer,address -O2 ${0} ${0%/*}/sha256.c -o ${0%%.c*} $* ;exit $?
//
//  Fuzzing harness for SHA-99 (build with -fsanitize=fuzzer,address)
//  Copyright (c) 2026 Mike Koci - EliseArt - https://elise-art.web.app
//
//  Copyright (c) 2010,2014 Literatecode, http://www.literatecode.com
//  Copyright (c) 2022 Ilia Levin (ilia@levin.sg)
//  Copyright (c) 2026 Mike Koci - EliseArt - https://elise-art.web.app
//  (SHA-99: memory-hard ROMix core, HMAC pepper, tooling, web port)
//

#include "sha99.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    uint32_t iterations = ((uint32_t) data[0] << 8 | data[1]) % 64u;
    uint32_t mem_kb;
    uint32_t ms = ((uint32_t) data[2] << 24) | ((uint32_t) data[3] << 16) |
                  ((uint32_t) data[4] << 8) | (uint32_t) data[5];
    switch (ms % 4u) {
        case 0: mem_kb = 1u; break;
        case 1: mem_kb = 2u; break;
        case 2: mem_kb = 8u; break;
        default: mem_kb = ms % 4096u; break;
    }
    size_t pw_len = data[6] % (size - 7);
    const uint8_t *pw = data + 7;
    const uint8_t *salt = data;
    size_t salt_len = (size_t) (data[7] % 32u) + 1u;

    uint8_t digest[SHA99_SIZE_BYTES];
    if (sha99_derive(pw, pw_len, salt, salt_len, iterations + 1u,
                     mem_kb, NULL, 0, digest) == 0) {
        char enc[SHA99_STR_MAX];
        if (sha99_str_encode(enc, sizeof(enc), salt, salt_len,
                             iterations + 1u, mem_kb, digest) > 0) {
            (void) sha99_str_verify(pw, pw_len, NULL, 0, enc);
            (void) sha99_str_needs_upgrade(enc, 1u, 1u);

            char tam[SHA99_STR_MAX];
            strncpy(tam, enc, sizeof(tam) - 1);
            tam[sizeof(tam) - 1] = '\0';
            size_t l = strlen(tam);
            tam[l / 2] = (char) (tam[l / 2] + 1);
            (void) sha99_str_verify(pw, pw_len, NULL, 0, tam);
        }
    }

    return 0;
}

#ifdef FUZZ_STANDALONE
#include <stdio.h>
#include <time.h>

int main(void)
{
    uint8_t buf[4096];
    unsigned long iters = 20000;

    srand((unsigned) time(NULL));
    for (unsigned long i = 0; i < iters; i++) {
        size_t n = (size_t) (rand() % 2048u);
        for (size_t j = 0; j < n; j++) {
            buf[j] = (uint8_t) (rand() & 0xff);
        }
        LLVMFuzzerTestOneInput(buf, n);
        if ((i % 5000ul) == 0) {
            printf("fuzz: %lu cases\n", i);
            fflush(stdout);
        }
    }
    printf("fuzz: %lu cases, no crashes\n", iters);

    return 0;
}
#endif
