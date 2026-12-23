#include "wots.h"
/* T values: the three 192-bit rows are Anza's (Alpenglow white paper v1.2, Table 13, raised T).
 * The 128-bit rows use the same rule: the first T above the mean with P(sum = T) <= 2^-14. */
const mb_params MB_SETS[] = {
  {"128-w256", 16, 8, 16, 2774, 128, "fits Toly's 325-byte budget"},
  {"128-w32",  16, 5, 26,  550, 128, "128-bit, cheaper to verify"},
  {"192-w256", 24, 8, 24, 3931, 192, "Anza Table 13, smallest 192-bit row"},
  {"192-w32",  24, 5, 39,  781, 192, "Anza Table 13, the row Anza recommends"},
};
const int MB_NSETS = sizeof(MB_SETS)/sizeof(MB_SETS[0]);
static int streq(const char *a,const char *b){ while(*a&&*a==*b){a++;b++;} return *a==*b; }
const mb_params *mb_find(const char *id){ for(int i=0;i<MB_NSETS;i++) if(streq(MB_SETS[i].id,id)) return &MB_SETS[i]; return 0; }
static void put64(uint8_t *b, uint64_t v){ for(int i=0;i<8;i++) b[i]=(uint8_t)(v>>(8*i)); }
static void cpy(uint8_t *d,const uint8_t *s,int n){ for(int i=0;i<n;i++) d[i]=s[i]; }
static int eq(const uint8_t *a,const uint8_t *b,int n){ uint8_t r=0; for(int i=0;i<n;i++) r|=a[i]^b[i]; return r==0; }
/* walk one chain from position `from` to `to` (to >= from), in place. One compression per step. */
static void chain(const mb_params *p, uint64_t keyid, int leaf, int idx, int from, int to, uint8_t *x) {
  uint8_t blk[64]; uint32_t st[8]; int n=p->n, L=13+n; unsigned bits=L*8;
  for(int i=0;i<64;i++) blk[i]=0;
  blk[0]=0x00; put64(blk+1,keyid); blk[9]=(uint8_t)leaf; blk[10]=(uint8_t)idx; blk[L]=0x80; blk[62]=(uint8_t)(bits>>8); blk[63]=(uint8_t)bits;
  for(int pos=from; pos<to; pos++){
    blk[11]=(uint8_t)pos; blk[12]=(uint8_t)(pos>>8); cpy(blk+13,x,n);
    for(int i=0;i<8;i++) st[i]=SHA_IV[i];
    sha256_compress(st,blk);
    for(int i=0;i<n;i++) x[i]=(uint8_t)(st[i>>2]>>(24-8*(i&3)));
  }
}
static void secret(const mb_params *p, const uint8_t seed[32], uint64_t keyid, int leaf, int idx, uint8_t *out) {
  uint8_t b[43], h[32]; b[0]=0x01; cpy(b+1,seed,32); put64(b+33,keyid); b[41]=(uint8_t)leaf; b[42]=(uint8_t)idx; sha256(h,b,43); cpy(out,h,p->n);
}
static void leaf_pk(const mb_params *p, uint64_t keyid, int leaf, const uint8_t *ends, uint8_t *out) {
  uint8_t b[10+MB_MAXLEN*MB_MAXN], h[32]; b[0]=0x02; put64(b+1,keyid); b[9]=(uint8_t)leaf; cpy(b+10,ends,p->len*p->n); sha256(h,b,10+p->len*p->n); cpy(out,h,p->n);
}
static void node(const mb_params *p, uint64_t keyid, int level, int idx, const uint8_t *l, const uint8_t *r, uint8_t *out) {
  uint8_t b[11+2*MB_MAXN], h[32]; b[0]=0x03; put64(b+1,keyid); b[9]=(uint8_t)level; b[10]=(uint8_t)idx; cpy(b+11,l,p->n); cpy(b+11+p->n,r,p->n); sha256(h,b,11+2*p->n); cpy(out,h,p->n);
}
void mb_root_from_leaves(const mb_params *p, uint64_t keyid, const uint8_t leaves[MB_SPENDS][MB_MAXN], uint8_t root[MB_MAXN]) {
  uint8_t a[MB_MAXN], b[MB_MAXN]; node(p,keyid,0,0,leaves[0],leaves[1],a); node(p,keyid,0,1,leaves[2],leaves[3],b); node(p,keyid,1,0,a,b,root);
}
void mb_keygen(const mb_params *p, const uint8_t seed[32], uint64_t keyid, uint8_t leaves[MB_SPENDS][MB_MAXN], uint8_t root[MB_MAXN]) {
  uint8_t ends[MB_MAXLEN*MB_MAXN];
  for(int j=0;j<MB_SPENDS;j++){
    for(int i=0;i<p->len;i++){ secret(p,seed,keyid,j,i,ends+i*p->n); chain(p,keyid,j,i,0,mb_w(p)-1,ends+i*p->n); }
    leaf_pk(p,keyid,j,ends,leaves[j]);
  }
  mb_root_from_leaves(p,keyid,leaves,root);
}
static void bind_msg(const mb_params *p, uint64_t keyid, int leaf, const uint8_t *root, const uint8_t msg[32], uint8_t out[32]) {
  uint8_t b[10+MB_MAXN+32]; b[0]=0x05; put64(b+1,keyid); b[9]=(uint8_t)leaf; cpy(b+10,root,p->n); cpy(b+10+p->n,msg,32); sha256(out,b,10+p->n+32);
}
/* digits of H(0x04 || r || m'), most significant bits first; returns their sum */
static int digits(const mb_params *p, const uint8_t r[MB_RND], const uint8_t m[32], uint16_t *d) {
  uint8_t blk[64]; uint32_t st[8]; uint8_t h[32]; int L=1+MB_RND+32; unsigned bits=L*8, acc=0; int nb=0, k=0, sum=0;
  for(int i=0;i<64;i++) blk[i]=0;
  blk[0]=0x04; cpy(blk+1,r,MB_RND); cpy(blk+1+MB_RND,m,32); blk[L]=0x80; blk[62]=(uint8_t)(bits>>8); blk[63]=(uint8_t)bits;
  for(int i=0;i<8;i++) st[i]=SHA_IV[i];
  sha256_compress(st,blk);
  for(int i=0;i<32;i++) h[i]=(uint8_t)(st[i>>2]>>(24-8*(i&3)));
  for(int i=0;i<p->len;i++){
    while(nb<p->lgw){ acc=(acc<<8)|h[k++]; nb+=8; }
    d[i]=(uint16_t)((acc>>(nb-p->lgw))&((1u<<p->lgw)-1)); nb-=p->lgw; sum+=d[i];
  }
  return sum;
}
void mb_sign(const mb_params *p, const uint8_t seed[32], uint64_t keyid, int leaf, const uint8_t leaves[MB_SPENDS][MB_MAXN],
             const uint8_t root[MB_MAXN], const uint8_t msg[32], const uint8_t rnd8[8], uint8_t *sig, uint64_t *tries) {
  uint8_t m[32], r[MB_RND]; uint16_t d[MB_MAXLEN]; uint64_t ctr=0; int n=p->n; uint8_t inner[MB_MAXN];
  bind_msg(p,keyid,leaf,root,msg,m);
  cpy(r+8,rnd8,8);
  for(;;){ put64(r,ctr); if(digits(p,r,m,d)==p->T) break; ctr++; }
  if(tries) *tries=ctr+1;
  cpy(sig,r,MB_RND);
  for(int i=0;i<p->len;i++){ uint8_t *x=sig+MB_RND+i*n; secret(p,seed,keyid,leaf,i,x); chain(p,keyid,leaf,i,0,d[i],x); }
  cpy(sig+MB_RND+p->len*n, leaves[leaf^1], n);
  if(leaf<2) node(p,keyid,0,1,leaves[2],leaves[3],inner); else node(p,keyid,0,0,leaves[0],leaves[1],inner);
  cpy(sig+MB_RND+p->len*n+n, inner, n);
}
int mb_verify(const mb_params *p, uint64_t keyid, int leaf, const uint8_t root[MB_MAXN], const uint8_t msg[32], const uint8_t *sig) {
  uint8_t m[32], ends[MB_MAXLEN*MB_MAXN], lp[MB_MAXN], a[MB_MAXN], r[MB_MAXN]; uint16_t d[MB_MAXLEN]; int n=p->n;
  const uint8_t *sib=sig+MB_RND+p->len*n, *inner=sib+n;
  if(leaf<0||leaf>=MB_SPENDS) return 0;
  bind_msg(p,keyid,leaf,root,msg,m);
  if(digits(p,sig,m,d)!=p->T) return 0;
  for(int i=0;i<p->len;i++){ cpy(ends+i*n,sig+MB_RND+i*n,n); chain(p,keyid,leaf,i,d[i],mb_w(p)-1,ends+i*n); }
  leaf_pk(p,keyid,leaf,ends,lp);
  if(leaf&1) node(p,keyid,0,leaf>>1,sib,lp,a); else node(p,keyid,0,leaf>>1,lp,sib,a);
  if(leaf<2) node(p,keyid,1,0,a,inner,r); else node(p,keyid,1,0,inner,a,r);
  return eq(r,root,n);
}
