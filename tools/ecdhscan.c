// ecdhscan - test whether the 48-byte world-auth proof equals x(d * P_server)
// for a static 48-byte scalar d found in the image (LE), over a shard.
//
//   ecdhscan <image> <auth.bin> <challenge.bin> <shard> <nshards>
// Prints:  HIT off=0x.. d=<hex>   (then exit 0)
// Build: gcc -O2 -o ecdhscan ecdhscan.c -lcrypto

#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

static uint32_t u32(const unsigned char *b,int o){uint32_t v;memcpy(&v,b+o,4);return v;}
static unsigned char *readf(const char*p,size_t*n){FILE*f=fopen(p,"rb");if(!f){perror(p);exit(2);}fseek(f,0,SEEK_END);long l=ftell(f);fseek(f,0,SEEK_SET);unsigned char*b=malloc(l?l:1);if(fread(b,1,l,f)!=(size_t)l){perror("r");exit(2);}fclose(f);*n=l;return b;}

int main(int argc,char**argv){
    if(argc<6){fprintf(stderr,"usage: %s image auth.bin challenge.bin shard nshards\n",argv[0]);return 2;}
    size_t dn; unsigned char*d=readf(argv[1],&dn);
    size_t an; unsigned char*A=readf(argv[2],&an);
    size_t cn; unsigned char*C=readf(argv[3],&cn);
    int shard=atoi(argv[4]),nsh=atoi(argv[5]);
    unsigned char proof[48]; memcpy(proof,A+48,48);
    size_t csz=u32(C,0); unsigned char*chal=C+20; size_t pt_off=17;
    if(csz-4<65){fprintf(stderr,"short challenge\n");return 2;}
    unsigned char *pt=chal+pt_off; // 48-byte LE x

    EC_GROUP *g=EC_GROUP_new_by_curve_name(NID_secp384r1);
    BN_CTX *ctx=BN_CTX_new();
    // decompress: y = sqrt(x^3+ax+b) mod p
    BN_CTX_start(ctx);
    BIGNUM *p=BN_CTX_get(ctx),*a=BN_CTX_get(ctx),*b=BN_CTX_get(ctx),*X=BN_CTX_get(ctx),*Y=BN_CTX_get(ctx),*rhs=BN_CTX_get(ctx),*e=BN_CTX_get(ctx),*t=BN_CTX_get(ctx);
    EC_GROUP_get_curve(g,p,a,b,ctx);
    BN_lebin2bn(pt,48,X);
    BN_mod_sqr(rhs,X,p,ctx);
    BN_mod_mul(rhs,rhs,X,p,ctx);       // x^3
    BN_mod_mul(t,a,X,p,ctx); BN_mod_add(rhs,rhs,t,p,ctx);
    BN_mod_add(rhs,rhs,b,p,ctx);       // x^3+ax+b
    // p % 4 == 3 -> y = rhs^((p+1)/4)
    BN_copy(e,p); BN_add_word(e,1); BN_rshift(e,e,2);
    BN_mod_exp(Y,rhs,e,p,ctx);
    BN_mod_sqr(t,Y,p,ctx);
    if(BN_cmp(t,rhs)!=0){fprintf(stderr,"challenge point not on curve\n");return 3;}
    EC_POINT *P=EC_POINT_new(g),*Q=EC_POINT_new(g);
    if(!EC_POINT_set_affine_coordinates(g,P,X,Y,ctx)){fprintf(stderr,"set fail\n");return 3;}
    BIGNUM *sc=BN_new(),*QX=BN_new();
    BN_CTX_end(ctx);
    unsigned char out[48];
    long tested=0;
    for(size_t base=0; base+48<dn; base+=(size_t)nsh*8){
        size_t off=base+(size_t)shard*8;
        if(off+48>=dn) break;
        BN_lebin2bn(d+off,48,sc);
        if(BN_is_zero(sc)||BN_num_bits(sc)>384) continue;
        if(!EC_POINT_mul(g,Q,NULL,P,sc,ctx)) continue;
        if(!EC_POINT_get_affine_coordinates(g,Q,QX,NULL,ctx)) continue;
        BN_bn2lebinpad(QX,out,48);
        tested++;
        if(memcmp(out,proof,48)==0){
            printf("HIT off=0x%zx d=",off);
            for(int i=0;i<48;i++)printf("%02x",d[off+i]);
            printf("\n"); fflush(stdout); return 0;
        }
        if((tested & 0x3ffff)==0){fprintf(stderr,"\r%d%%",(int)(100.0*base/dn));fflush(stderr);}
    }
    fprintf(stderr,"\nshard %d tested=%ld no match\n",shard,tested);
    return 1;
}
