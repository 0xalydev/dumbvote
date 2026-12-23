/* Vote transaction and the on-chain unspent-key buffer, after Toly's 18 Dec 2026 sketch. */
#ifndef MB_VOTE_H
#define MB_VOTE_H
#include "wots.h"
#define MB_HDR 8            /* validator u16, key_seq u32, leaf u8, type u8 */
enum { MB_NOTAR=0, MB_NOTAR_FALLBACK=1, MB_REFILL=2 };
enum { MB_OK=0, MB_E_VALIDATOR=1, MB_E_KEY_UNKNOWN=2, MB_E_SPENT=3, MB_E_SIG=4 };
static inline int mb_vote_bytes(const mb_params *p){ return MB_HDR + 32 + p->n + mb_sig_bytes(p); }
typedef struct { uint16_t validator; uint32_t key_seq; uint8_t leaf, type; const uint8_t *bank, *next, *sig; } mb_vote;
void mb_vote_parse(const mb_params *p, const uint8_t *tx, mb_vote *v);
void mb_vote_msg(const mb_params *p, const uint8_t *tx, uint64_t slot, uint8_t out[32]);
static inline uint64_t mb_keyid(uint16_t validator, uint32_t seq){ return ((uint64_t)validator<<32)|seq; }
/* signature check only: is this tx a valid spend of `root` for `slot`? */
int mb_vote_check(const mb_params *p, const uint8_t *tx, uint64_t slot, const uint8_t *root);
/* per-validator on-chain state: a window of keys [base, base+count), each with 4 spend bits */
typedef struct { uint32_t base, count, cap; uint8_t *roots, *mask; } mb_buf;
const uint8_t *mb_buf_root(const mb_params *p, const mb_buf *b, uint32_t seq);
void mb_buf_push(const mb_params *p, mb_buf *b, const uint8_t *root, uint32_t depth);
/* full rule: key in window, leaf unspent, signature valid; then spend it and append the next key */
int mb_apply(const mb_params *p, mb_buf *b, uint32_t depth, const uint8_t *tx, uint64_t slot);
#endif
