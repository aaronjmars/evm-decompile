/*
 * selector_brute: brute-force function names for 4-byte selectors (keccak256 of "prefix+name+suffix").
 *
 * build:  cc -O3 -march=native -o selector_brute selector_brute.c
 * usage:  selector_brute -t 0x28f3a2e1:'()' -t 0xcf6b4ce9:'(uint8)' [-p PREFIX] [-c CHARSET] [-m MINLEN] [-M MAXLEN]
 *                        [-s SHARD/NSHARDS] [-f FIRSTCHARSET] [-a]
 *   -t SEL:SUFFIX   target selector and the signature tail that follows the name (repeatable)
 *   -p PREFIX       fixed text before the enumerated part, e.g. "set"
 *   -c CHARSET      characters to enumerate (default a-z)
 *   -f FIRSTCHARSET characters allowed as the first enumerated char (default: same as -c), e.g. "ABC...Z" after "set"
 *   -s I/N          run shard I of N (split on the first enumerated char) to use several cores
 *   -a              keep going after every target has a hit (default: exit as soon as each target has one)
 * Cost: one keccak per distinct suffix per candidate, so search a still-missing selector alone, not with the others.
 * Speed: about 3M hashes/s per 2 vCPU cloud core; all lowercase names up to 7 chars for one selector take ~25 min.
 * A hit is a 32-bit collision: any colliding name compiles to identical bytecode, it is not proof of the original name.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void keccakf(uint64_t st[25]) {
    uint64_t bc[5], t;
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
            bc[0] = st[j];
            st[j] = ROL(t, ROTC[i]);
            t = bc[0];
        }
#pragma GCC unroll 5
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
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
static const char *tsuf_in[MAXT];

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
            tsuf_in[nt] = gsuf[g];
            nt++;
        } else if (!strcmp(argv[i], "-p") && i + 1 < argc) prefix = argv[++i];
        else if (!strcmp(argv[i], "-c") && i + 1 < argc) charset = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc) first = argv[++i];
        else if (!strcmp(argv[i], "-m") && i + 1 < argc) minlen = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-M") && i + 1 < argc) maxlen = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
            if (sscanf(argv[++i], "%d/%d", &shard, &nshards) != 2 || nshards < 1) return fprintf(stderr, "bad -s\n"), 2;
        } else if (!strcmp(argv[i], "-a")) keep_going = 1;
        else return fprintf(stderr, "usage: see header of selector_brute.c\n"), 2;
    }
    if (!nt) return fprintf(stderr, "need at least one -t SEL:SUFFIX\n"), 2;
    if (!first) first = charset;
    size_t nc = strlen(charset), nf = strlen(first), pl = strlen(prefix);
    unsigned long long tried = 0;
    for (int len = minlen; len <= maxlen; len++) {
        int idx[40] = {0};
        block_t blk[MAXG];
        for (int g = 0; g < ng; g++) {
            size_t sl = strlen(gsuf[g]), total = pl + len + sl;
            if (total >= 135) return fprintf(stderr, "signature too long\n"), 2;
            memset(&blk[g], 0, sizeof blk[g]);
            memcpy(blk[g].b, prefix, pl);
            memcpy(blk[g].b + pl + len, gsuf[g], sl);
            blk[g].b[total] ^= 0x01;
            blk[g].b[135] ^= 0x80;
            for (int k = 0; k < len; k++) blk[g].b[pl + k] = (unsigned char)(k == 0 ? first[0] : charset[0]);
        }
        for (;;) {
            if (idx[0] % nshards == shard) {
                for (int g = 0; g < ng; g++) {
                    uint64_t st[25];
                    memcpy(st, blk[g].w, sizeof st);
                    keccakf(st);
                    uint32_t h = (uint32_t)st[0];
                    tried++;
                    for (int t = 0; t < nt; t++) {
                        if (tgrp[t] == g && h == tsel[t]) {
                            printf("HIT 0x%08x %.*s%s\n", tsel_be[t], (int)(pl + len), (char *)blk[g].b, gsuf[g]);
                            fflush(stdout);
                            thit[t] = 1;
                            int all = 1;
                            for (int u = 0; u < nt; u++) all &= thit[u];
                            if (all && !keep_going) return 0;
                        }
                    }
                }
            }
            int k = len - 1;
            while (k >= 0) {
                idx[k]++;
                if (idx[k] < (int)(k == 0 ? nf : nc)) break;
                idx[k] = 0;
                k--;
            }
            if (k < 0) break;
            for (int j = k; j < len; j++) {
                unsigned char ch = (unsigned char)(j == 0 ? first[idx[0]] : charset[idx[j]]);
                for (int g = 0; g < ng; g++) blk[g].b[pl + j] = ch;
            }
        }
        fprintf(stderr, "len %d done (%llu hashes)\n", len, tried);
    }
    return 0;
}
