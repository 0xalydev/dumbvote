/* Target-sum Winternitz one-time signatures with a 4-leaf tree per key ("4 spends").
 * Research code. Not audited. Do not protect funds with it. */
#ifndef MB_WOTS_H
#define MB_WOTS_H
#include "sha256.h"
#define MB_RND 16      /* grinding randomizer bytes in every signature */
#define MB_MAXN 24     /* largest hash size in bytes */
#define MB_MAXLEN 48   /* most chains */
#define MB_SPENDS 4    /* signatures per key */
typedef struct { const char *id; int n, lgw, len, T, bits; const char *note; } mb_params;
extern const mb_params MB_SETS[]; extern const int MB_NSETS;
const mb_params *mb_find(const char *id);
static inline int mb_w(const mb_params *p){ return 1<<p->lgw; }
static inline int mb_sig_bytes(const mb_params *p){ return MB_RND + p->len*p->n + 2*p->n; }
/* key = 4 one-time keys under one n-byte root. leaves[j] = one-time public key j. */
void mb_keygen(const mb_params *p, const uint8_t seed[32], uint64_t keyid, uint8_t leaves[MB_SPENDS][MB_MAXN], uint8_t root[MB_MAXN]);
void mb_root_from_leaves(const mb_params *p, uint64_t keyid, const uint8_t leaves[MB_SPENDS][MB_MAXN], uint8_t root[MB_MAXN]);
/* rnd8: 8 fresh random bytes. tries: grinding attempts used. */
void mb_sign(const mb_params *p, const uint8_t seed[32], uint64_t keyid, int leaf, const uint8_t leaves[MB_SPENDS][MB_MAXN],
             const uint8_t root[MB_MAXN], const uint8_t msg[32], const uint8_t rnd8[8], uint8_t *sig, uint64_t *tries);
int  mb_verify(const mb_params *p, uint64_t keyid, int leaf, const uint8_t root[MB_MAXN], const uint8_t msg[32], const uint8_t *sig);
#endif
