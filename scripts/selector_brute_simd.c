/*
 * selector_brute_simd: same CLI and output as selector_brute.c, but keccak-f runs on LANES candidates at once
 * (GCC vector extensions: 8 lanes with AVX-512, 4 with AVX2). About 3-5x faster than the scalar tool on one core.
 *
 * build (AVX-512 box):  gcc -O3 -march=native -mprefer-vector-width=512 -DLANES=8 -o selector_brute_simd selector_brute_simd.c
 * build (AVX2 box):     gcc -O3 -march=native -DLANES=4 -o selector_brute_simd selector_brute_simd.c
 * usage: identical to selector_brute (-t SEL:SUFFIX, -p, -c, -f, -m, -M, -s I/N, -a).
 * Cost model is the same: one keccak per distinct suffix per candidate. A hit is a 4-byte collision.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef LANES
#define LANES 8
#endif
typedef uint64_t vec __attribute__((vector_size(8 * LANES)));

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

#define ROL(x, s) (((x) << (s)) | ((x) >> (64 - (s))))

static inline vec bcast(uint64_t x) {
    vec v;
    for (int i = 0; i < LANES; i++) v[i] = x;
    return v;
}

static void keccakf(vec st[25]) {
    vec bc[5], t, tmp;
#pragma GCC unroll 24
    for (int r = 0; r < 24; r++) {
#pragma GCC unroll 5
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
#pragma GCC unroll 5
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROL(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
#pragma GCC unroll 24
        for (int i = 0; i < 24; i++) {
            int j = PILN[i];
            tmp = st[j];
            st[j] = ROL(t, ROTC[i]);
            t = tmp;
        }
#pragma GCC unroll 5
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= bcast(RC[r]);
    }
}

#define MAXT 16
#define MAXG 8
static uint32_t tsel[MAXT]; /* little-endian lane-0 form of the selector */
static uint32_t tsel_be[MAXT];
static int tgrp[MAXT];
static int thit[MAXT];
static char gsuf[MAXG][64];
static int ng, nt;

typedef union {
    unsigned char b[200];
    uint64_t w[25];
} block_t;

int main(int argc, char **argv) {
    const char *prefix = "", *charset = "abcdefghijklmnopqrstuvwxyz", *first = NULL;
    int minlen = 1, maxlen = 6, shard = 0, nshards = 1, keep_going = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc && nt < MAXT) {
            char *a = argv[++i];
            char *colon = strchr(a, ':');
            if (!colon) return fprintf(stderr, "bad -t\n"), 2;
            uint32_t be = (uint32_t)strtoul(a, NULL, 16);
            tsel_be[nt] = be;
            tsel[nt] = __builtin_bswap32(be);
            int g = 0;
            while (g < ng && strcmp(gsuf[g], colon + 1)) g++;
            if (g == ng) {
                if (ng == MAXG) return fprintf(stderr, "too many suffixes\n"), 2;
                snprintf(gsuf[ng++], sizeof gsuf[0], "%s", colon + 1);
            }
            tgrp[nt] = g;
            nt++;
        } else if (!strcmp(argv[i], "-p") && i + 1 < argc) prefix = argv[++i];
        else if (!strcmp(argv[i], "-c") && i + 1 < argc) charset = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc) first = argv[++i];
        else if (!strcmp(argv[i], "-m") && i + 1 < argc) minlen = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-M") && i + 1 < argc) maxlen = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
            if (sscanf(argv[++i], "%d/%d", &shard, &nshards) != 2 || nshards < 1) return fprintf(stderr, "bad -s\n"), 2;
        } else if (!strcmp(argv[i], "-a")) keep_going = 1;
        else return fprintf(stderr, "usage: see header of selector_brute_simd.c\n"), 2;
    }
    if (!nt) return fprintf(stderr, "need at least one -t SEL:SUFFIX\n"), 2;
    if (!first) first = charset;
    size_t nc = strlen(charset), nf = strlen(first), pl = strlen(prefix);
    unsigned long long tried = 0;
    for (int len = minlen; len <= maxlen; len++) {
        if (len > 30) return fprintf(stderr, "name too long\n"), 2;
        int idx[40] = {0};
        block_t blk[MAXG];
        vec base[MAXG][25];
        for (int g = 0; g < ng; g++) {
            size_t sl = strlen(gsuf[g]), total = pl + len + sl;
            if (total >= 135) return fprintf(stderr, "signature too long\n"), 2;
            memset(&blk[g], 0, sizeof blk[g]);
            memcpy(blk[g].b, prefix, pl);
            memcpy(blk[g].b + pl + len, gsuf[g], sl);
            blk[g].b[total] ^= 0x01;
            blk[g].b[135] ^= 0x80;
            for (int i = 0; i < 25; i++) base[g][i] = bcast(blk[g].w[i]);
        }
        int w0 = (int)(pl / 8), w1 = (int)((pl + len - 1) / 8);
        int done = 0;
        while (!done) {
            unsigned char nm[LANES][32];
            int n = 0;
            while (n < LANES && !done) {
                if (idx[0] % nshards == shard) {
                    for (int k = 0; k < len; k++) nm[n][k] = (unsigned char)(k == 0 ? first[idx[0]] : charset[idx[k]]);
                    n++;
                }
                int k = len - 1;
                while (k >= 0) {
                    idx[k]++;
                    if (idx[k] < (int)(k == 0 ? nf : nc)) break;
                    idx[k] = 0;
                    k--;
                }
                if (k < 0) done = 1;
            }
            if (!n) break;
            for (int l = n; l < LANES; l++) memcpy(nm[l], nm[n - 1], sizeof nm[l]);
            for (int g = 0; g < ng; g++) {
                vec st[25];
                memcpy(st, base[g], sizeof st);
                for (int w = w0; w <= w1; w++) {
                    uint64_t lanes[LANES];
                    for (int l = 0; l < LANES; l++) {
                        unsigned char tmp[8];
                        memcpy(tmp, blk[g].b + 8 * w, 8);
                        for (int p = 8 * w; p < 8 * w + 8; p++)
                            if (p >= (int)pl && p < (int)pl + len) tmp[p - 8 * w] = nm[l][p - (int)pl];
                        memcpy(&lanes[l], tmp, 8);
                    }
                    memcpy(&st[w], lanes, sizeof lanes);
                }
                keccakf(st);
                uint64_t out[LANES];
                memcpy(out, &st[0], sizeof out);
                tried += (unsigned long long)n;
                for (int l = 0; l < n; l++) {
                    uint32_t h = (uint32_t)out[l];
                    for (int t = 0; t < nt; t++) {
                        if (tgrp[t] == g && h == tsel[t]) {
                            printf("HIT 0x%08x %s%.*s%s\n", tsel_be[t], prefix, len, (char *)nm[l], gsuf[g]);
                            fflush(stdout);
                            thit[t] = 1;
                            int all = 1;
                            for (int u = 0; u < nt; u++) all &= thit[u];
                            if (all && !keep_going) return 0;
                        }
                    }
                }
            }
        }
        fprintf(stderr, "len %d done (%llu hashes)\n", len, tried);
    }
    return 0;
}
