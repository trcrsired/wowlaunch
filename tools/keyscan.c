// keyscan - brute-force a keyed 48-byte world-auth proof against key material
// found in a binary/memory image, for several message layouts.
//
//   keyscan <image> <auth.bin> <challenge.bin> <shard> <nshards>
//
// Tests HMAC-SHA384 (low-level SHA384, fast) for every 8-byte-aligned offset in
// the shard's slice, key lengths 16/32/48/64, over the message layouts below.
// Prints:  HIT off=0x.. keylen=.. msg=.. key=<hex>
//
// Build: gcc -O2 -o keyscan keyscan.c -lcrypto

#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

static uint32_t u32(const unsigned char *b, int o){ uint32_t v; memcpy(&v,b+o,4); return v; }
static unsigned char *readf(const char *p, size_t *n){
    FILE *f=fopen(p,"rb"); if(!f){perror(p);exit(2);} fseek(f,0,SEEK_END); long l=ftell(f); fseek(f,0,SEEK_SET);
    unsigned char *b=malloc(l?l:1); if(fread(b,1,l,f)!=(size_t)l){perror("read");exit(2);} fclose(f); *n=l; return b;
}

static unsigned char *msgs[16]; static size_t mlen[16]; static int nm=0;
static void addmsg(const unsigned char*a,size_t an,const unsigned char*b,size_t bn){
    unsigned char *m=malloc(an+bn?:1); if(an)memcpy(m,a,an); if(bn)memcpy(m+an,b,bn); msgs[nm]=m; mlen[nm]=an+bn; nm++;
}

int main(int argc,char**argv){
    if(argc<6){fprintf(stderr,"usage: %s image auth.bin challenge.bin shard nshards\n",argv[0]);return 2;}
    size_t dn; unsigned char*d=readf(argv[1],&dn);
    size_t an; unsigned char*A=readf(argv[2],&an);
    size_t cn; unsigned char*C=readf(argv[3],&cn);
    int shard=atoi(argv[4]), nsh=atoi(argv[5]);
    unsigned char proof[48]; memcpy(proof,A+48,48);
    unsigned char seed[8]; memcpy(seed,A+40,8);
    size_t csz=u32(C,0); unsigned char*chal=C+20; size_t clen=csz-4;
    size_t tlen=u32(A,97); unsigned char*ticket=A+101;
    addmsg(seed,8,chal,clen);           // 0 cs|chal
    addmsg(chal,clen,seed,8);           // 1 chal|cs
    addmsg(chal,clen,0,0);              // 2 chal
    addmsg(seed,8,chal+17,clen-17);     // 3 cs|point
    addmsg(chal+17,clen-17,seed,8);     // 4 point|cs
    addmsg(chal+17,clen-17,0,0);        // 5 point
    addmsg(seed,8,chal,16);             // 6 cs|seed16
    addmsg(seed,8,ticket,tlen);         // 7 cs|ticket
    addmsg(chal,clen,ticket,tlen);      // 8 chal|ticket

    static const size_t K[4]={16,32,48,64};
    unsigned char ipad[128],opad[128],inner[48];
    long tested=0;
    for(size_t base=0; base+128<dn; base+= (size_t)nsh*8){
        size_t off=base + (size_t)shard*8;
        if(off+128>=dn) break;
        for(int ki=0;ki<4;ki++){
            size_t kl=K[ki];
            memset(ipad,0x36,128); memset(opad,0x5c,128);
            for(size_t i=0;i<kl;i++){ ipad[i]^=d[off+i]; opad[i]^=d[off+i]; }
            SHA512_CTX ic0,oc0;
            SHA384_Init(&ic0); SHA384_Update(&ic0,ipad,128);
            SHA384_Init(&oc0); SHA384_Update(&oc0,opad,128);
            for(int mi=0;mi<nm;mi++){
                SHA512_CTX ic=ic0; SHA384_Update(&ic,msgs[mi],mlen[mi]); SHA384_Final(inner,&ic);
                SHA512_CTX oc=oc0; SHA384_Update(&oc,inner,48);
                unsigned char out[48]; SHA384_Final(out,&oc);
                tested++;
                if(memcmp(out,proof,48)==0){
                    printf("HIT off=0x%zx keylen=%zu msg=%d key=",off,kl,mi);
                    for(size_t i=0;i<kl;i++)printf("%02x",d[off+i]);
                    printf("\n"); fflush(stdout); return 0;
                }
            }
        }
    }
    fprintf(stderr,"shard %d tested=%ld no match\n",shard,tested);
    return 1;
}
