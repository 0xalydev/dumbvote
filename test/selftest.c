#include <stdio.h>
#include <string.h>
#include "../src/wots.h"
int main(void){
  uint8_t h[32]; int fail=0;
  static const uint8_t abc[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
  for(int ni=0;ni<2;ni++){
    if(ni) sha256_setup();
    sha256(h,(const uint8_t*)"abc",3); if(memcmp(h,abc,32)){printf("FAIL sha256 abc (ni=%d)\n",ni);fail=1;}
    uint8_t big[200],h2[32]; for(int i=0;i<200;i++) big[i]=i*7; sha256(h2,big,200);
    static uint8_t ref[32]; if(!ni) memcpy(ref,h2,32); else if(memcmp(ref,h2,32)){printf("FAIL sha-ni != portable\n");fail=1;}
  }
  printf("sha256 ok, sha-ni=%d\n",sha256_using_ni());
  uint8_t seed[32]; for(int i=0;i<32;i++) seed[i]=i+1;
  for(int s=0;s<MB_NSETS;s++){
    const mb_params *p=&MB_SETS[s]; uint8_t leaves[4][MB_MAXN],root[MB_MAXN],sig[2048],msg[32],rnd[8]={1,2,3,4,5,6,7,8}; uint64_t tries,kid=0x0007000000000042ULL;
    uint64_t c0=sha_count; mb_keygen(p,seed,kid,leaves,root); uint64_t kg=sha_count-c0;
    int ok=1; uint64_t vh=0,sh=0,tt=0;
    for(int leaf=0;leaf<4;leaf++){
      for(int i=0;i<32;i++) msg[i]=i*3+leaf;
      c0=sha_count; mb_sign(p,seed,kid,leaf,leaves,root,msg,rnd,sig,&tries); sh+=sha_count-c0-tries; tt+=tries;
      c0=sha_count; if(!mb_verify(p,kid,leaf,root,msg,sig)) ok=0; vh+=sha_count-c0;
      msg[5]^=1; if(mb_verify(p,kid,leaf,root,msg,sig)) ok=0; msg[5]^=1;            /* wrong message */
      sig[MB_RND+3]^=1; if(mb_verify(p,kid,leaf,root,msg,sig)) ok=0; sig[MB_RND+3]^=1; /* bent signature */
      if(mb_verify(p,kid,(leaf+1)&3,root,msg,sig)) ok=0;                            /* wrong leaf */
      if(mb_verify(p,kid+1,leaf,root,msg,sig)) ok=0;                                /* wrong key id */
    }
    printf("%-9s sig=%4d B  keygen=%6llu hashes  sign=%5llu  verify=%5llu  grind avg=%llu  %s\n",p->id,mb_sig_bytes(p),(unsigned long long)kg,(unsigned long long)sh/4,(unsigned long long)vh/4,(unsigned long long)tt/4,ok?"ok":"FAIL");
    if(!ok) fail=1;
  }
  return fail;
}
