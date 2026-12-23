#include "sha256.h"
MB_TLS uint64_t sha_count = 0;
const uint32_t SHA_IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void compress_portable(uint32_t st[8], const uint8_t *p) {
  uint32_t w[64], a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
  for (int i=0;i<16;i++) w[i]=((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|p[4*i+3];
  for (int i=16;i<64;i++){uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3),s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}
  for (int i=0;i<64;i++){
    uint32_t t1=h+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^(~e&g))+K[i]+w[i];
    uint32_t t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c));
    h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
  }
  st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e;st[5]+=f;st[6]+=g;st[7]+=h;
}
#if defined(__x86_64__) && !defined(__wasm__)
#include <immintrin.h>
#include <cpuid.h>
__attribute__((target("sha,sse4.1,ssse3")))
static void compress_ni(uint32_t state[8], const uint8_t *data) {
  __m128i STATE0, STATE1, MSG, TMP, MSG0, MSG1, MSG2, MSG3, ABEF_SAVE, CDGH_SAVE;
  const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
  TMP = _mm_loadu_si128((const __m128i*)&state[0]);
  STATE1 = _mm_loadu_si128((const __m128i*)&state[4]);
  TMP = _mm_shuffle_epi32(TMP, 0xB1);
  STATE1 = _mm_shuffle_epi32(STATE1, 0x1B);
  STATE0 = _mm_alignr_epi8(TMP, STATE1, 8);
  STATE1 = _mm_blend_epi16(STATE1, TMP, 0xF0);
  ABEF_SAVE = STATE0; CDGH_SAVE = STATE1;
#define RND4(M,k) MSG=_mm_add_epi32(M,_mm_loadu_si128((const __m128i*)&K[k])); STATE1=_mm_sha256rnds2_epu32(STATE1,STATE0,MSG); MSG=_mm_shuffle_epi32(MSG,0x0E); STATE0=_mm_sha256rnds2_epu32(STATE0,STATE1,MSG);
  MSG0=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+0)),MASK);
  MSG1=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+16)),MASK);
  MSG2=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+32)),MASK);
  MSG3=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+48)),MASK);
  RND4(MSG0,0) RND4(MSG1,4) RND4(MSG2,8) RND4(MSG3,12)
  for (int k=16;k<64;k+=16) {
#define SCHED(A,B,C,D) A=_mm_sha256msg1_epu32(A,B); A=_mm_add_epi32(A,_mm_alignr_epi8(D,C,4)); A=_mm_sha256msg2_epu32(A,D);
    SCHED(MSG0,MSG1,MSG2,MSG3) RND4(MSG0,k)
    SCHED(MSG1,MSG2,MSG3,MSG0) RND4(MSG1,k+4)
    SCHED(MSG2,MSG3,MSG0,MSG1) RND4(MSG2,k+8)
    SCHED(MSG3,MSG0,MSG1,MSG2) RND4(MSG3,k+12)
  }
  STATE0=_mm_add_epi32(STATE0,ABEF_SAVE); STATE1=_mm_add_epi32(STATE1,CDGH_SAVE);
  TMP=_mm_shuffle_epi32(STATE0,0x1B); STATE1=_mm_shuffle_epi32(STATE1,0xB1);
  STATE0=_mm_blend_epi16(TMP,STATE1,0xF0); STATE1=_mm_alignr_epi8(STATE1,TMP,8);
  _mm_storeu_si128((__m128i*)&state[0],STATE0); _mm_storeu_si128((__m128i*)&state[4],STATE1);
}
static int use_ni = 0;
void sha256_setup(void){ unsigned a,b,c,d; use_ni = 0; if (__get_cpuid_count(7,0,&a,&b,&c,&d)) use_ni = (b>>29)&1; }
int sha256_using_ni(void){ return use_ni; }
void sha256_compress(uint32_t st[8], const uint8_t blk[64]){ sha_count++; if (use_ni) compress_ni(st,blk); else compress_portable(st,blk); }
#else
void sha256_setup(void){}
int sha256_using_ni(void){ return 0; }
void sha256_compress(uint32_t st[8], const uint8_t blk[64]){ sha_count++; compress_portable(st,blk); }
#endif
void sha256(uint8_t out[32], const uint8_t *in, size_t len) {
  uint32_t st[8]; uint8_t blk[64]; size_t i, rem = len; uint64_t bits = (uint64_t)len*8;
  for (i=0;i<8;i++) st[i]=SHA_IV[i];
  while (rem>=64){ sha256_compress(st,in); in+=64; rem-=64; }
  for (i=0;i<rem;i++) blk[i]=in[i];
  blk[rem++]=0x80;
  if (rem>56){ while(rem<64) blk[rem++]=0; sha256_compress(st,blk); rem=0; }
  while(rem<56) blk[rem++]=0;
  for (i=0;i<8;i++) blk[56+i]=(uint8_t)(bits>>(56-8*i));
  sha256_compress(st,blk);
  for (i=0;i<8;i++){ out[4*i]=st[i]>>24; out[4*i+1]=st[i]>>16; out[4*i+2]=st[i]>>8; out[4*i+3]=st[i]; }
}
