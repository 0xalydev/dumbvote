/* Browser build: verify the votes of one real block exported by bin/sim. */
#include "vote.h"
#define EXPORT(name) __attribute__((export_name(#name)))
void *memcpy(void *d,const void *s,unsigned long n){ unsigned char *a=d; const unsigned char *b=s; while(n--) *a++=*b++; return d; }
void *memset(void *d,int c,unsigned long n){ unsigned char *a=d; while(n--) *a++=(unsigned char)c; return d; }
static uint8_t FILEBUF[4u<<20]; static uint8_t RES[16384];
static const mb_params *P; static uint32_t NTX; static uint64_t SLOT; static const uint8_t *ROOTS; static uint8_t *BLOCK; static int VB;
EXPORT(mb_file) uint8_t *mb_file(void){ return FILEBUF; }
EXPORT(mb_res)  uint8_t *mb_res(void){ return RES; }
EXPORT(mb_load) int mb_load(int len){
  const uint8_t *f=FILEBUF; if(len<24||f[0]!='M'||f[1]!='B'||f[2]!='K'||f[3]!='1'||f[4]>=MB_NSETS) return -1;
  P=&MB_SETS[f[4]]; VB=f[6]|(f[7]<<8); SLOT=0; for(int i=0;i<8;i++) SLOT|=(uint64_t)f[8+i]<<(8*i);
  NTX=(uint32_t)f[16]|((uint32_t)f[17]<<8)|((uint32_t)f[18]<<16)|((uint32_t)f[19]<<24);
  if(VB!=mb_vote_bytes(P)||NTX>sizeof RES||24u+NTX*(uint32_t)(P->n+VB)!=(uint32_t)len) return -2;
  ROOTS=f+24; BLOCK=FILEBUF+24+NTX*(uint32_t)P->n; return (int)NTX;
}
EXPORT(mb_check) int mb_check(int from,int to){ int ok=0; for(int i=from;i<to&&i<(int)NTX;i++){ RES[i]=(uint8_t)mb_vote_check(P,BLOCK+(uint32_t)i*(uint32_t)VB,SLOT,ROOTS+(uint32_t)i*(uint32_t)P->n); ok+=RES[i]; } return ok; }
EXPORT(mb_flip) void mb_flip(int i,int off){ BLOCK[(uint32_t)i*(uint32_t)VB+(uint32_t)off]^=1; }
EXPORT(mb_hashes) double mb_hashes(void){ return (double)sha_count; }
EXPORT(mb_vote_size) int mb_vote_size(void){ return VB; }
EXPORT(mb_set) int mb_set(void){ return (int)(P-MB_SETS); }
EXPORT(mb_slot) double mb_slot(void){ return (double)SLOT; }
