/* matchbook sim: N validators cast real hash-signed votes into blocks; every vote is verified.
 * Bytes and hash counts are exact. Times are for this machine. Nothing here models the network. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include "vote.h"
typedef struct { uint8_t seed[32]; uint32_t next_use, next_gen; uint8_t (*leaves)[MB_SPENDS][MB_MAXN]; uint64_t rng; } signer;
static const mb_params *P; static int N=2000, SLOTS=50, DEPTH=32, GRACE=4, THREADS=2; static double LOSS=0.0, FALLBACK=0.0;
static signer *SG; static mb_buf *ST; static uint8_t *OUT; static int *OUTN; static int VB, CAP; static uint64_t SLOT;
typedef struct { uint64_t ns_keygen, ns_sign, h_keygen, h_sign, n_keygen, n_sign, tries, lost; } tstat;
static tstat TS[64];
static uint64_t now_thread(void){ struct timespec t; clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t); return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec; }
static uint64_t now_wall(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec; }
static uint64_t splitmix(uint64_t *s){ uint64_t z=(*s+=0x9e3779b97f4a7c15ull); z=(z^(z>>30))*0xbf58476d1ce4e5b9ull; z=(z^(z>>27))*0x94d049bb133111ebull; return z^(z>>31); }
static double frand(uint64_t *s){ return (double)(splitmix(s)>>11)/9007199254740992.0; }
static void gen_key(int v, uint32_t seq, uint8_t *root, tstat *t){
  uint64_t t0=now_thread(), h0=sha_count;
  mb_keygen(P,SG[v].seed,mb_keyid((uint16_t)v,seq),SG[v].leaves[seq%CAP],root);
  t->ns_keygen+=now_thread()-t0; t->h_keygen+=sha_count-h0; t->n_keygen++;
}
static void emit(int v, uint32_t seq, int leaf, int type, const uint8_t *bank, const uint8_t *next, tstat *t){
  uint8_t *tx=OUT+((size_t)v*MB_SPENDS+OUTN[v])*VB, m[32], rnd[8], root[MB_MAXN]; uint64_t r=splitmix(&SG[v].rng), tries;
  tx[0]=(uint8_t)v; tx[1]=(uint8_t)(v>>8); tx[2]=(uint8_t)seq; tx[3]=(uint8_t)(seq>>8); tx[4]=(uint8_t)(seq>>16); tx[5]=(uint8_t)(seq>>24); tx[6]=(uint8_t)leaf; tx[7]=(uint8_t)type;
  memcpy(tx+MB_HDR,bank,32); memcpy(tx+MB_HDR+32,next,P->n); memcpy(rnd,&r,8);
  uint64_t t0=now_thread(), h0=sha_count;
  mb_root_from_leaves(P,mb_keyid((uint16_t)v,seq),SG[v].leaves[seq%CAP],root);
  mb_vote_msg(P,tx,SLOT,m);
  mb_sign(P,SG[v].seed,mb_keyid((uint16_t)v,seq),leaf,SG[v].leaves[seq%CAP],root,m,rnd,tx+MB_HDR+32+P->n,&tries);
  t->ns_sign+=now_thread()-t0; t->h_sign+=sha_count-h0; t->n_sign++; t->tries+=tries; OUTN[v]++;
}
static uint8_t BANK[32];
static void *slot_worker(void *arg){
  int id=(int)(intptr_t)arg; tstat *t=&TS[id]; uint8_t zero[MB_MAXN]={0}, next[MB_MAXN];
  for(int v=id; v<N; v+=THREADS){
    signer *s=&SG[v]; mb_buf *b=&ST[v]; uint32_t c=s->next_use++; OUTN[v]=0;
    if(frand(&s->rng)<LOSS){ t->lost++; continue; }              /* this vote never lands; key c stays unspent */
    int ahead=(int)(b->base+b->count)-(int)(c+1), target=DEPTH-GRACE, leaf=0;
    int extra = (frand(&s->rng)<FALLBACK) ? MB_SPENDS-1 : 0;      /* worst case: all four spends used */
    for(;;){
      int want = ahead<target; const uint8_t *nx=zero;
      if(want){ gen_key(v,s->next_gen++,next,t); nx=next; ahead++; }
      emit(v,c,leaf,leaf==0?MB_NOTAR:(extra>0?MB_NOTAR_FALLBACK:MB_REFILL),BANK,nx,t);
      if(leaf>0 && extra>0) extra--;
      leaf++;
      if(leaf>=MB_SPENDS) break;
      if(!(extra>0) && !(ahead<target)) break;
    }
  }
  return 0;
}
static void *init_worker(void *arg){
  int id=(int)(intptr_t)arg; uint8_t root[MB_MAXN]; tstat *t=&TS[id];
  for(int v=id; v<N; v+=THREADS) for(int k=0;k<DEPTH-GRACE;k++){ gen_key(v,SG[v].next_gen++,root,t); mb_buf_push(P,&ST[v],root,(uint32_t)DEPTH); }
  return 0;
}
static void run_threads(void *(*fn)(void*)){ pthread_t th[64]; for(int i=0;i<THREADS;i++) pthread_create(&th[i],0,fn,(void*)(intptr_t)i); for(int i=0;i<THREADS;i++) pthread_join(th[i],0); }
int main(int argc, char **argv){
  const char *set="128-w256", *out=0, *dump=0; int dump_slot=-1;
  for(int i=1;i<argc;i++){
    if(!strcmp(argv[i],"--set")) set=argv[++i]; else if(!strcmp(argv[i],"--validators")) N=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--slots")) SLOTS=atoi(argv[++i]); else if(!strcmp(argv[i],"--depth")) DEPTH=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--grace")) GRACE=atoi(argv[++i]); else if(!strcmp(argv[i],"--threads")) THREADS=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--loss")) LOSS=atof(argv[++i]); else if(!strcmp(argv[i],"--fallback")) FALLBACK=atof(argv[++i]);
    else if(!strcmp(argv[i],"--out")) out=argv[++i]; else if(!strcmp(argv[i],"--dump")) { dump=argv[++i]; dump_slot=atoi(argv[++i]); }
    else { fprintf(stderr,"unknown arg %s\n",argv[i]); return 2; }
  }
  P=mb_find(set); if(!P){ fprintf(stderr,"unknown set %s\n",set); return 2; }
  if(N>65535||THREADS>64||DEPTH<=GRACE){ fprintf(stderr,"bad args\n"); return 2; }
  sha256_setup(); VB=mb_vote_bytes(P); CAP=1; while(CAP<DEPTH+1) CAP<<=1;
  SG=calloc((size_t)N,sizeof(signer)); ST=calloc((size_t)N,sizeof(mb_buf)); OUT=malloc((size_t)N*MB_SPENDS*VB); OUTN=calloc((size_t)N,sizeof(int));
  uint64_t g=0x6d61746368626f6bull;
  for(int v=0;v<N;v++){ for(int i=0;i<4;i++){ uint64_t x=splitmix(&g); memcpy(SG[v].seed+8*i,&x,8); } SG[v].rng=splitmix(&g);
    SG[v].leaves=calloc((size_t)CAP,sizeof(*SG[v].leaves)); ST[v].cap=(uint32_t)CAP; ST[v].roots=calloc((size_t)CAP,(size_t)P->n); ST[v].mask=calloc((size_t)CAP,1); }
  /* single-thread hash speed on the chain workload */
  uint64_t t0=now_thread(), h0=sha_count; { uint8_t l[MB_SPENDS][MB_MAXN], r[MB_MAXN]; for(int i=0;i<40;i++) mb_keygen(P,SG[0].seed,0xffff000000000000ull+i,l,r); }
  double hash_ns=(double)(now_thread()-t0)/(double)(sha_count-h0);
  uint64_t w0=now_wall(); run_threads(init_worker); double init_s=(now_wall()-w0)/1e9;
  tstat init={0}; for(int i=0;i<THREADS;i++){ init.ns_keygen+=TS[i].ns_keygen; init.h_keygen+=TS[i].h_keygen; init.n_keygen+=TS[i].n_keygen; } memset(TS,0,sizeof TS);
  uint8_t *block=malloc((size_t)N*MB_SPENDS*VB); uint64_t tot_bytes=0, tot_tx=0, max_bytes=0, ns_verify=0, h_verify=0, rejected=0, accepted=0;
  uint64_t gb=1;
  for(SLOT=0; SLOT<(uint64_t)SLOTS; SLOT++){
    for(int i=0;i<4;i++){ uint64_t x=splitmix(&gb); memcpy(BANK+8*i,&x,8); }
    run_threads(slot_worker);
    size_t len=0; int ntx=0;
    for(int v=0;v<N;v++){ memcpy(block+len,OUT+(size_t)v*MB_SPENDS*VB,(size_t)OUTN[v]*VB); len+=(size_t)OUTN[v]*VB; ntx+=OUTN[v]; }
    if(dump && (int)SLOT==dump_slot){
      FILE *f=fopen(dump,"wb"); uint8_t hd[24]={'M','B','K','1',(uint8_t)(P-MB_SETS),(uint8_t)P->n,(uint8_t)(VB),(uint8_t)(VB>>8)};
      uint32_t nt=(uint32_t)ntx; memcpy(hd+8,&SLOT,8); memcpy(hd+16,&nt,4); fwrite(hd,1,24,f);
      for(int i=0;i<ntx;i++){ mb_vote v; mb_vote_parse(P,block+(size_t)i*VB,&v); fwrite(mb_buf_root(P,&ST[v.validator],v.key_seq),1,(size_t)P->n,f); }
      fwrite(block,1,len,f); fclose(f);
    }
    uint64_t tv=now_thread(), hv=sha_count;                       /* what every node does with the block */
    for(int i=0;i<ntx;i++){ const uint8_t *tx=block+(size_t)i*VB; int v=tx[0]|(tx[1]<<8); if(mb_apply(P,&ST[v],(uint32_t)DEPTH,tx,SLOT)==MB_OK) accepted++; else rejected++; }
    ns_verify+=now_thread()-tv; h_verify+=sha_count-hv;
    tot_bytes+=len; tot_tx+=(uint64_t)ntx; if(len>max_bytes) max_bytes=len;
  }
  /* negative controls on the last block: each must be refused */
  int neg_ok=1; { uint8_t *tx=block, cp[2048]; int v=tx[0]|(tx[1]<<8), e; mb_vote pv; mb_vote_parse(P,tx,&pv);
    uint8_t mask=ST[v].mask[pv.key_seq%ST[v].cap];                 /* which spends of that key are used */
    if(mb_apply(P,&ST[v],(uint32_t)DEPTH,tx,SLOT-1)!=MB_E_SPENT) neg_ok=0;                 /* replay of a spent leaf */
    for(int leaf=1; leaf<MB_SPENDS; leaf++){                                              /* signature moved to another leaf */
      memcpy(cp,tx,(size_t)VB); cp[6]=(uint8_t)leaf; e=mb_apply(P,&ST[v],(uint32_t)DEPTH,cp,SLOT-1);
      if(e!=(((mask>>leaf)&1)?MB_E_SPENT:MB_E_SIG)) neg_ok=0; }
    memcpy(cp,tx,(size_t)VB); cp[MB_HDR]^=1; if(mb_vote_check(P,cp,SLOT-1,mb_buf_root(P,&ST[v],pv.key_seq))) neg_ok=0;          /* other bank hash */
    memcpy(cp,tx,(size_t)VB); if(mb_vote_check(P,cp,SLOT,mb_buf_root(P,&ST[v],pv.key_seq))) neg_ok=0;                           /* same vote, other slot */
    memcpy(cp,tx,(size_t)VB); cp[2]^=0x40; cp[3]^=0x7f; if(mb_apply(P,&ST[v],(uint32_t)DEPTH,cp,SLOT-1)!=MB_E_KEY_UNKNOWN) neg_ok=0; /* key not in buffer */
  }
  tstat s={0}; for(int i=0;i<THREADS;i++){ s.ns_keygen+=TS[i].ns_keygen; s.ns_sign+=TS[i].ns_sign; s.h_keygen+=TS[i].h_keygen; s.h_sign+=TS[i].h_sign; s.n_keygen+=TS[i].n_keygen; s.n_sign+=TS[i].n_sign; s.tries+=TS[i].tries; s.lost+=TS[i].lost; }
  double slots=(double)SLOTS, bpb=(double)tot_bytes/slots;
  int minahead=1<<30; for(int v=0;v<N;v++){ int a=(int)(ST[v].base+ST[v].count)-(int)SG[v].next_use; if(a<minahead) minahead=a; }
  FILE *f=out?fopen(out,"w"):stdout;
  fprintf(f,"{\n \"set\":\"%s\",\"hash_bytes\":%d,\"w\":%d,\"chains\":%d,\"target_sum\":%d,\"security_bits\":%d,\n",P->id,P->n,mb_w(P),P->len,P->T,P->bits);
  fprintf(f," \"validators\":%d,\"slots\":%d,\"depth\":%d,\"grace\":%d,\"loss\":%.4f,\"fallback\":%.2f,\"sha_ni\":%d,\"threads\":%d,\n",N,SLOTS,DEPTH,GRACE,LOSS,FALLBACK,sha256_using_ni(),THREADS);
  fprintf(f," \"sig_bytes\":%d,\"vote_bytes\":%d,\"tx_total\":%llu,\"accepted\":%llu,\"rejected\":%llu,\"lost_votes\":%llu,\"negative_controls_ok\":%d,\n",mb_sig_bytes(P),VB,(unsigned long long)tot_tx,(unsigned long long)accepted,(unsigned long long)rejected,(unsigned long long)s.lost,neg_ok);
  fprintf(f," \"block_bytes_avg\":%.1f,\"block_bytes_max\":%llu,\"tx_per_block_avg\":%.2f,\n",bpb,(unsigned long long)max_bytes,(double)tot_tx/slots);
  fprintf(f," \"hash_ns\":%.2f,\n",hash_ns);
  fprintf(f," \"verify_hashes_per_vote\":%.1f,\"verify_us_per_vote\":%.2f,\"verify_ms_per_block\":%.3f,\n",(double)h_verify/(double)tot_tx,(double)ns_verify/1e3/(double)tot_tx,(double)ns_verify/1e6/slots);
  fprintf(f," \"sign_hashes_per_vote\":%.1f,\"sign_us_per_vote\":%.2f,\"grind_tries_avg\":%.1f,\n",(double)s.h_sign/(double)s.n_sign,(double)s.ns_sign/1e3/(double)s.n_sign,(double)s.tries/(double)s.n_sign);
  fprintf(f," \"keygen_hashes_per_key\":%.1f,\"keygen_us_per_key\":%.2f,\"keys_generated\":%llu,\"prefill_keys\":%llu,\"prefill_wall_s\":%.2f,\n",(double)(s.h_keygen+init.h_keygen)/(double)(s.n_keygen+init.n_keygen),(double)(s.ns_keygen+init.ns_keygen)/1e3/(double)(s.n_keygen+init.n_keygen),(unsigned long long)s.n_keygen,(unsigned long long)init.n_keygen,init_s);
  fprintf(f," \"min_unspent_ahead\":%d,\"buffer_state_bytes_per_validator\":%d\n}\n",minahead,DEPTH*(P->n+1)+8);
  if(out) fclose(f);
  return (rejected==0 && neg_ok) ? 0 : 1;
}
