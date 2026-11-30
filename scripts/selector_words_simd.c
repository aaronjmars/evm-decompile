/*
 * selector_words_simd: dictionary-pair search for 4-byte selectors or event topics, SIMD keccak (see selector_brute_simd.c).
 * Names are built from a word list: single words and pairs of words (w1+w2), in these case styles:
 *   mode 0: Pascal   Cap(w1)+Cap(w2)      mode 1: camel   w1+Cap(w2)      mode 2: Cap(w1) + w2 (e.g. Setowner)
 * build: gcc -O3 -march=native -mprefer-vector-width=512 -DLANES=8 -o selector_words_simd selector_words_simd.c
 * usage: selector_words_simd -w words.txt -t SEL:SUFFIX [-t ...] [-x MAXWORDLEN] [-p PREFIX] [-s I/N] [-z MODES e.g. 01]
 * Words are read as [A-Za-z]+ lines, lower-cased, de-duplicated. Output "HIT 0xSEL name+suffix"; a 4-byte hit on an
 * event topic is only a candidate: confirm the full 32-byte topic (cast keccak) before believing it.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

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
static uint32_t tsel[MAXT], tsel_be[MAXT];
static int tgrp[MAXT], thit[MAXT];
static char gsuf[MAXG][64];
static int ng, nt;
static const char *prefix = "";
static unsigned long long tried;

typedef union {
    unsigned char b[200];
    uint64_t w[25];
} block_t;

static char (*words)[24];
static int nw;

/* batch of up to LANES names; returns 1 when a full exit was requested */
static char nm[LANES][96];
static int nl, nn;

static int flush_batch(int keep_going) {
    if (!nn) return 0;
    for (int l = nn; l < LANES; l++) memcpy(nm[l], nm[nn - 1], sizeof nm[l]);
    for (int g = 0; g < ng; g++) {
        vec st[25];
        block_t blk[LANES];
        for (int l = 0; l < LANES; l++) {
            size_t pl = strlen(prefix), len = strlen(nm[l]), sl = strlen(gsuf[g]), total = pl + len + sl;
            memset(&blk[l], 0, sizeof blk[l]);
            memcpy(blk[l].b, prefix, pl);
            memcpy(blk[l].b + pl, nm[l], len);
            memcpy(blk[l].b + pl + len, gsuf[g], sl);
            blk[l].b[total] ^= 0x01;
            blk[l].b[135] ^= 0x80;
        }
        for (int i = 0; i < 25; i++) {
            uint64_t lanes[LANES];
            for (int l = 0; l < LANES; l++) lanes[l] = blk[l].w[i];
            memcpy(&st[i], lanes, sizeof lanes);
        }
        keccakf(st);
        uint64_t out[LANES];
        memcpy(out, &st[0], sizeof out);
        tried += (unsigned long long)nn;
        for (int l = 0; l < nn; l++) {
            uint32_t h = (uint32_t)out[l];
            for (int t = 0; t < nt; t++)
                if (tgrp[t] == g && h == tsel[t]) {
                    printf("HIT 0x%08x %s%s%s\n", tsel_be[t], prefix, nm[l], gsuf[g]);
                    fflush(stdout);
                    thit[t] = 1;
                    int all = 1;
                    for (int u = 0; u < nt; u++) all &= thit[u];
                    if (all && !keep_going) return 1;
                }
        }
    }
    nn = 0;
    return 0;
}

static int add(const char *s) {
    snprintf(nm[nn++], sizeof nm[0], "%s", s);
    return nn == LANES ? flush_batch(1) : 0;
}

static int cmp(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

int main(int argc, char **argv) {
    const char *wfile = NULL, *modes = "01";
    int shard = 0, nshards = 1, maxwl = 7;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc && nt < MAXT) {
            char *a = argv[++i], *colon = strchr(a, ':');
            if (!colon) return fprintf(stderr, "bad -t\n"), 2;
            uint32_t be = (uint32_t)strtoul(a, NULL, 16);
            tsel_be[nt] = be;
            tsel[nt] = __builtin_bswap32(be);
            int g = 0;
            while (g < ng && strcmp(gsuf[g], colon + 1)) g++;
            if (g == ng) snprintf(gsuf[ng++], sizeof gsuf[0], "%s", colon + 1);
            tgrp[nt++] = g;
        } else if (!strcmp(argv[i], "-w") && i + 1 < argc) wfile = argv[++i];
        else if (!strcmp(argv[i], "-p") && i + 1 < argc) prefix = argv[++i];
        else if (!strcmp(argv[i], "-x") && i + 1 < argc) maxwl = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-z") && i + 1 < argc) modes = argv[++i];
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
            if (sscanf(argv[++i], "%d/%d", &shard, &nshards) != 2 || nshards < 1) return fprintf(stderr, "bad -s\n"), 2;
        } else return fprintf(stderr, "usage: see header\n"), 2;
    }
    if (!nt || !wfile) return fprintf(stderr, "need -w FILE and at least one -t\n"), 2;
    FILE *f = fopen(wfile, "r");
    if (!f) return fprintf(stderr, "cannot open %s\n", wfile), 2;
    words = malloc(sizeof(char[24]) * 400000);
    char line[256];
    while (fgets(line, sizeof line, f) && nw < 400000) {
        size_t n = strcspn(line, "\r\n");
        line[n] = 0;
        int ok = n > 0 && (int)n <= maxwl;
        for (size_t k = 0; k < n && ok; k++) ok = isalpha((unsigned char)line[k]);
        if (!ok) continue;
        for (size_t k = 0; k < n; k++) line[k] = (char)tolower((unsigned char)line[k]);
        memcpy(words[nw++], line, n + 1);
    }
    fclose(f);
    /* de-duplicate (the list is usually sorted case-insensitively but not after lowercasing) */
    qsort(words, (size_t)nw, 24, cmp);
    int m = 0;
    for (int i = 0; i < nw; i++)
        if (!m || strcmp(words[m - 1], words[i])) memcpy(words[m++], words[i], 24);
    nw = m;
    fprintf(stderr, "%d words\n", nw);
    for (const char *mp = modes; *mp; mp++) {
        int mode = *mp - '0';
        for (int i = 0; i < nw; i++) {
            if (i % nshards != shard) continue;
            char a[48], b[24], s[96];
            snprintf(a, sizeof a, "%s", words[i]);
            if (mode == 0 || mode == 2) a[0] = (char)toupper((unsigned char)a[0]);
            if (add(a)) return 0; /* single word in this style */
            for (int j = 0; j < nw; j++) {
                snprintf(b, sizeof b, "%s", words[j]);
                if (mode != 2) b[0] = (char)toupper((unsigned char)b[0]);
                snprintf(s, sizeof s, "%s%s", a, b);
                if (add(s)) return 0;
            }
        }
        fprintf(stderr, "mode %d done (%llu hashes)\n", mode, tried);
    }
    flush_batch(0);
    fprintf(stderr, "done (%llu hashes)\n", tried);
    return 0;
}
