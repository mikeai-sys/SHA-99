# SHA-99

**SHA-99** is a hardened, memory-hard password hashing tool built on a clean
implementation of the SHA-256 secure hash algorithm defined in
[FIPS 180-4](https://csrc.nist.gov/publications/detail/fips/180/4/final).

Copyright (c) 2026 **Mike Koci — EliseArt** — <https://elise-art.web.app>

> Try it in your browser: open `web/index.html` or the hosted playground.

The underlying SHA-256 core is not byte-oriented. It may complement
a portable byte-oriented C version of AES-256 at
[www.literatecode.com/aes256](http://www.literatecode.com/aes256)


## SHA-99 hardened password hashing (v3)

`sha99.c` / `sha99.h` build a password KDF on top of the SHA-256 core, using the ROMix construction shared with scrypt and Argon2:

* **Memory-hardness** — a sequential fill plus data-dependent random-access
  mixing over a `mem_kb`-sized buffer (power of two), so GPU/ASIC crackers
  lose their edge.
* **HMAC-SHA256 pepper** — a server-side secret kept outside the database;
  hashes stay safe even if the DB alone leaks.
* **Per-user salt** — random 16 bytes via `sha99_gen_salt()` (reads
  `/dev/urandom`, fails closed).
* **Self-describing storage strings** — `$sha99$v=3$i=<iterations>,m=<mem_kb>$<salt>$<digest>`
  so parameters travel with the hash and costs can be raised over time
  (`sha99_str_needs_upgrade()`).
* **Regression vectors** — embedded known-answer tests (`make test99`),
  including HMAC-SHA256 KATs and edge cases (empty password, long pepper,
  minimum work).
* **Quality tooling** — `make bench99` measures cost per login; `make fuzz99`
  builds an ASan fuzz harness (libFuzzer, or a standalone ASan driver when
  the fuzzer runtime is unavailable); `make verify99` runs CBMC.

Properties: derivation state is entirely per-call local, so SHA-99 is
thread-safe; the access pattern mirrors Argon2id's hybrid design — a
data-independent sequential fill followed by data-dependent random mixing.

Signup:
```c
uint8_t salt[SHA99_SALT_BYTES], digest[SHA99_SIZE_BYTES];
char enc[SHA99_STR_MAX];
sha99_gen_salt(salt, sizeof(salt));
sha99_derive(pw, pw_len, salt, sizeof(salt),
             SHA99_RECOMMENDED_ITERATIONS, SHA99_RECOMMENDED_MEM_KB,
             pepper, pepper_len, digest);
sha99_str_encode(enc, sizeof(enc), salt, sizeof(salt),
                 SHA99_RECOMMENDED_ITERATIONS, SHA99_RECOMMENDED_MEM_KB,
                 digest);
/* store enc; keep pepper outside the database */
```

Login: `sha99_str_verify(pw, pw_len, pepper, pepper_len, stored) == 0`

Note: this is a self-contained custom scheme. For systems that require a
reviewed standard, prefer Argon2id via libsodium.


## Compile

This implementation supports `clang` (recommended) and `GCC` C compilers.
Other compilers may also work with some minor code tweaking. Apologies for
not caring about the seamless support of the MSVC compiler any longer.
Check the legacy section below if you still need that.

Use `make` or `sh sha256.c -c -o sha256.o` to compile into an object file
that you may link with your project later.

Use `make test` or `sh sha256.c -DSHA256_SELF_TEST__` to compile an
executable binary that will perform a few known answer tests for SHA-256.


## Formal verification

We rely on [C Bounded Model Checker](http://www.cprover.org/cbmc/) to formally
verify code properties.

Use `make verify` to verify the self-testing code. 

If you want to focus verification on a single function, use
`make verify FUNC=XYZ`, where `XYZ` is a function name.

Check [https://github.com/diffblue/cbmc](https://github.com/diffblue/cbmc)
for the latest version of CBMC.


## History

* 2010: The original code was written.
* 2013: The original code was published on [GitHub](https://github.com/ilvn/SHA256).
* 2014: The Mark 2 version was written (cleaner, closer to a reference implementation, formally verifiable).
* 2017: The Mark 2 version was added to the repository.
* 2022: The revamped Mark 2 version superseded the original code.

### Legacy

The original version is still available under the tag 
[legacy](https://github.com/ilvn/SHA256/releases/tag/legacy) and provided
only for reference. Therefore, it is no longer supported or recommended.

## Credits

* SHA-256 core based on the Literatecode implementation by Ilia Levin
  (MIT license, see LICENSE).
* SHA-99 v3 (ROMix memory-hardening, HMAC pepper, storage format,
  tooling, web playground) by Mike Koci — EliseArt —
  <https://elise-art.web.app>
