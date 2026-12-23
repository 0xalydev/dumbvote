/* SHA-256: portable compress, optional SHA-NI. Counts every compression. */
#ifndef MB_SHA256_H
#define MB_SHA256_H
#include <stdint.h>
#include <stddef.h>
#ifdef __wasm__
#define MB_TLS
#else
#define MB_TLS __thread
#endif
extern MB_TLS uint64_t sha_count;          /* compressions done by this thread */
extern const uint32_t SHA_IV[8];
void sha256_setup(void);                    /* picks SHA-NI when the CPU has it */
int  sha256_using_ni(void);
void sha256_compress(uint32_t st[8], const uint8_t blk[64]);
void sha256(uint8_t out[32], const uint8_t *in, size_t len);
#endif
