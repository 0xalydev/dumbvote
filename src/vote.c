#include "vote.h"
void mb_vote_parse(const mb_params *p, const uint8_t *tx, mb_vote *v) {
  v->validator=(uint16_t)(tx[0]|(tx[1]<<8)); v->key_seq=(uint32_t)tx[2]|((uint32_t)tx[3]<<8)|((uint32_t)tx[4]<<16)|((uint32_t)tx[5]<<24);
  v->leaf=tx[6]; v->type=tx[7]; v->bank=tx+MB_HDR; v->next=tx+MB_HDR+32; v->sig=tx+MB_HDR+32+p->n;
}
void mb_vote_msg(const mb_params *p, const uint8_t *tx, uint64_t slot, uint8_t out[32]) {
  uint8_t b[1+MB_HDR+8+32+MB_MAXN]; int k=0; b[k++]=0x06;
  for(int i=0;i<MB_HDR;i++) b[k++]=tx[i];
  for(int i=0;i<8;i++) b[k++]=(uint8_t)(slot>>(8*i));
  for(int i=0;i<32+p->n;i++) b[k++]=tx[MB_HDR+i];
  sha256(out,b,(size_t)k);
}
int mb_vote_check(const mb_params *p, const uint8_t *tx, uint64_t slot, const uint8_t *root) {
  mb_vote v; uint8_t m[32]; mb_vote_parse(p,tx,&v); mb_vote_msg(p,tx,slot,m);
  return mb_verify(p, mb_keyid(v.validator,v.key_seq), v.leaf, root, m, v.sig);
}
const uint8_t *mb_buf_root(const mb_params *p, const mb_buf *b, uint32_t seq) {
  if(seq<b->base || seq>=b->base+b->count) return 0;
  return b->roots + (size_t)(seq % b->cap)*p->n;
}
void mb_buf_push(const mb_params *p, mb_buf *b, const uint8_t *root, uint32_t depth) {
  uint32_t seq=b->base+b->count; uint8_t *d=b->roots+(size_t)(seq % b->cap)*p->n;
  for(int i=0;i<p->n;i++) d[i]=root[i];
  b->mask[seq % b->cap]=0; b->count++;
  while(b->count>depth){ b->base++; b->count--; }   /* oldest key falls out */
}
int mb_apply(const mb_params *p, mb_buf *b, uint32_t depth, const uint8_t *tx, uint64_t slot) {
  mb_vote v; const uint8_t *root; int any=0; mb_vote_parse(p,tx,&v);
  root=mb_buf_root(p,b,v.key_seq); if(!root) return MB_E_KEY_UNKNOWN;
  if(v.leaf>=MB_SPENDS || (b->mask[v.key_seq % b->cap]>>v.leaf)&1) return MB_E_SPENT;
  if(!mb_vote_check(p,tx,slot,root)) return MB_E_SIG;
  b->mask[v.key_seq % b->cap] |= (uint8_t)(1u<<v.leaf);
  for(int i=0;i<p->n;i++) any|=v.next[i];
  if(any) mb_buf_push(p,b,v.next,depth);
  return MB_OK;
}
