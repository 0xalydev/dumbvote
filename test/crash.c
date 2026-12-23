/* Stateful-key safety: crash a signer at random points and count one-time keys that signed twice.
 * "reserve" = write the key number to disk before signing. "naive" = write it after sending.
 * Part 1 is a state machine over millions of votes. Part 2 repeats it with real signatures and the chain rule. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../src/vote.h"
static uint64_t splitmix(uint64_t *s){ uint64_t z=(*s+=0x9e3779b97f4a7c15ull); z=(z^(z>>30))*0xbf58476d1ce4e5b9ull; z=(z^(z>>27))*0x94d049bb133111ebull; return z^(z>>31); }
static double frand(uint64_t *s){ return (double)(splitmix(s)>>11)/9007199254740992.0; }
typedef struct { uint64_t votes, crashes, reused_local, reused_public, burned; } res;
/* one signer, `votes` slots. crash chance per slot, crash point uniform over the 4 gaps. */
static res machine(int reserve_first, uint64_t votes, double pcrash, uint64_t seed){
  res r={0}; uint64_t rng=seed; uint32_t durable=0, mem=0; uint32_t last_key=0xffffffff; int signed_n=0, sent_n=0;
  for(uint64_t t=0;t<votes;t++){
    int crash = frand(&rng)<pcrash ? (int)(splitmix(&rng)%4) : -1;   /* 0: before step 1 ... 3: after step 3 */
    uint32_t key=mem; int did_sign=0, did_send=0;
    if(crash==0) goto restart;
    if(reserve_first){ durable=key+1; if(crash==1) goto restart; did_sign=1; if(crash==2) goto restart; did_send=1; }
    else             { did_sign=1; if(crash==1) goto restart; did_send=1; if(crash==2) goto restart; durable=key+1; }
    mem=key+1;
    if(crash==3) goto restart;
    goto account;
  restart:
    r.crashes++; mem=durable;                                       /* memory is gone, disk survives */
  account:
    if(key==last_key){ if(did_sign){ if(signed_n>=1) r.reused_local++; signed_n++; } if(did_send){ if(sent_n>=1) r.reused_public++; sent_n++; } }
    else { if(last_key!=0xffffffff && signed_n==0) r.burned++; last_key=key; signed_n=did_sign; sent_n=did_send; }
    r.votes++;
  }
  return r;
}
int main(int argc,char **argv){
  const char *out = argc>1 ? argv[1] : 0; FILE *f = out ? fopen(out,"w") : stdout;
  uint64_t V=5000000; double pc=0.02;
  res a=machine(1,V,pc,11), b=machine(0,V,pc,11);
  /* Part 2: real signatures. A naive signer crashes after sending; after restart it signs a new bank hash with the same key. */
  sha256_setup(); const mb_params *p=mb_find("128-w32"); int VB=mb_vote_bytes(p), n=p->n, trials=2000;
  uint8_t seed[32]; for(int i=0;i<32;i++) seed[i]=(uint8_t)(i*5+1);
  mb_buf st={0}; st.cap=8; st.roots=calloc(8,(size_t)n); st.mask=calloc(8,1);
  int both_valid=0, first_ok=0, second_refused=0, second_accepted_when_first_lost=0; uint64_t rng=7; double restart_ns=0;
  for(int t=0;t<trials;t++){
    uint8_t leaves[MB_SPENDS][MB_MAXN], root[MB_MAXN], tx1[2048]={0}, tx2[2048]={0}, m[32], rnd[8]; uint64_t kid=mb_keyid(7,(uint32_t)t), r;
    mb_keygen(p,seed,kid,leaves,root); st.base=(uint32_t)t; st.count=0; mb_buf_push(p,&st,root,4);
    for(int k=0;k<2;k++){ uint8_t *tx=k?tx2:tx1; tx[0]=7; tx[2]=(uint8_t)t; tx[3]=(uint8_t)(t>>8); tx[6]=0; tx[7]=MB_NOTAR;
      for(int i=0;i<32;i++) tx[MB_HDR+i]=(uint8_t)splitmix(&rng);          /* a different bank hash each time */
      struct timespec x,y; clock_gettime(CLOCK_MONOTONIC,&x);
      if(k){ mb_keygen(p,seed,kid,leaves,root); }                          /* restart: rebuild the key from the seed */
      mb_vote_msg(p,tx,100+(uint64_t)t,m); r=splitmix(&rng); memcpy(rnd,&r,8);
      mb_sign(p,seed,kid,0,leaves,root,m,rnd,tx+MB_HDR+32+n,0);
      clock_gettime(CLOCK_MONOTONIC,&y); if(k) restart_ns+=(y.tv_sec-x.tv_sec)*1e9+(y.tv_nsec-x.tv_nsec); }
    if(mb_vote_check(p,tx1,100+(uint64_t)t,root) && mb_vote_check(p,tx2,100+(uint64_t)t,root) && memcmp(tx1,tx2,(size_t)VB)) both_valid++;
    if(t&1){ if(mb_apply(p,&st,4,tx1,100+(uint64_t)t)==MB_OK) first_ok++; if(mb_apply(p,&st,4,tx2,100+(uint64_t)t)==MB_E_SPENT) second_refused++; }
    else   { if(mb_apply(p,&st,4,tx2,100+(uint64_t)t)==MB_OK) second_accepted_when_first_lost++; }   /* first vote was sent but never landed */
  }
  fprintf(f,"{\n \"votes_per_mode\":%llu,\"crash_chance_per_vote\":%.2f,\n",(unsigned long long)V,pc);
  fprintf(f," \"reserve_first\":{\"crashes\":%llu,\"keys_signed_twice\":%llu,\"double_signs_that_left_the_machine\":%llu,\"keys_burned_unused\":%llu},\n",(unsigned long long)a.crashes,(unsigned long long)a.reused_local,(unsigned long long)a.reused_public,(unsigned long long)a.burned);
  fprintf(f," \"naive\":{\"crashes\":%llu,\"keys_signed_twice\":%llu,\"double_signs_that_left_the_machine\":%llu,\"keys_burned_unused\":%llu},\n",(unsigned long long)b.crashes,(unsigned long long)b.reused_local,(unsigned long long)b.reused_public,(unsigned long long)b.burned);
  fprintf(f," \"real_signatures\":{\"set\":\"%s\",\"trials\":%d,\"pairs_where_both_signatures_verify\":%d,\"first_landed\":%d,\"second_refused_as_spent\":%d,\"second_accepted_when_first_never_landed\":%d,\"restart_to_signed_vote_ms\":%.3f}\n}\n",
    p->id,trials,both_valid,first_ok,second_refused,second_accepted_when_first_lost,restart_ns/1e6/trials);
  if(out) fclose(f);
  return (a.reused_local==0 && a.reused_public==0 && both_valid==trials && second_refused==first_ok) ? 0 : 1;
}
