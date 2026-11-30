/*
 * event_brute: find an event name for a full 32-byte topic0 by gluing identifier pieces (Reward+Rate+Updated).
 * A hit compares all 32 bytes, so it IS the real name (no collision risk), unlike a 4-byte selector.
 *
 * build:  cc -O3 -march=native -o event_brute event_brute.c        (macOS arm64: cc -O3 -mcpu=native)
 * usage:  event_brute -w pieces.txt -t 0xTOPIC:'(address,uint256)' [-t ...] [-k 3] [-n 1000] [-L 40]
 *                     [-p PREFIX] [-s I/N] [-a]
 *   -w FILE     pieces, one per line, most likely first (event_words.py --pieces-out); used as written (Pascal case)
 *   -t T:SHAPE  full 32-byte topic and the argument tuple without names or `indexed` (repeatable, shapes may differ)
 *   -k K        up to K pieces per name (default 3)
 *   -n N        only the first N pieces of the file (default 1000): N^K candidates per shape
 *   -L LEN      longest name in characters (default 40), the signature-length bound
 *   -p PREFIX   fixed text before the pieces
 *   -s I/N      shard I of N (split on the first piece) to use several cores
 *   -a          keep going after every target has a hit
 * Cost: one keccak per candidate per distinct shape. ~6M/s per Mac core: k=3, n=1000 is 1e9 per shape (~3 min).
 * Exit 0 when every target has a hit, else 1.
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
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROL(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PILN[i];
            bc[0] = st[j];
            st[j] = ROL(t, ROTC[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

#define MAXT 16
#define MAXK 6
static uint64_t tw[MAXT][4]; /* target topic as 4 little-endian lanes */
static char tshape[MAXT][128];
static int thit[MAXT], nt;
static char shapes[MAXT][128];
static int nshape;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv) {
    const char *wfile = NULL, *prefix = "";
    int K = 3, N = 1000, L = 40, shard = 0, nshards = 1, keep = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc && nt < MAXT) {
            char *a = argv[++i], *colon = strchr(a, ':');
            if (!colon) return fprintf(stderr, "bad -t (want 0xTOPIC:SHAPE)\n"), 2;
            const char *h = a;
            if (h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) h += 2;
            if (colon - h != 64) return fprintf(stderr, "topic must be 32 bytes (64 hex digits)\n"), 2;
            unsigned char b[32];
            for (int k = 0; k < 32; k++) {
                int hi = hexval(h[2 * k]), lo = hexval(h[2 * k + 1]);
                if (hi < 0 || lo < 0) return fprintf(stderr, "bad hex in topic\n"), 2;
                b[k] = (unsigned char)(hi * 16 + lo);
            }
            memcpy(tw[nt], b, 32); /* keccak lanes are little-endian: byte order matches memory order */
            snprintf(tshape[nt], sizeof tshape[0], "%s", colon + 1);
            int g = 0;
            while (g < nshape && strcmp(shapes[g], colon + 1)) g++;
            if (g == nshape) snprintf(shapes[nshape++], sizeof shapes[0], "%s", colon + 1);
            nt++;
        } else if (!strcmp(argv[i], "-w") && i + 1 < argc) wfile = argv[++i];
        else if (!strcmp(argv[i], "-k") && i + 1 < argc) K = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) N = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-L") && i + 1 < argc) L = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-p") && i + 1 < argc) prefix = argv[++i];
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
            if (sscanf(argv[++i], "%d/%d", &shard, &nshards) != 2 || nshards < 1) return fprintf(stderr, "bad -s\n"), 2;
        } else if (!strcmp(argv[i], "-a")) keep = 1;
        else return fprintf(stderr, "usage: see the header of event_brute.c\n"), 2;
    }
    if (!wfile || !nt) return fprintf(stderr, "need -w pieces.txt and at least one -t 0xTOPIC:SHAPE\n"), 2;
    if (K < 1 || K > MAXK) return fprintf(stderr, "-k must be 1..%d\n", MAXK), 2;
    FILE *f = fopen(wfile, "r");
    if (!f) return fprintf(stderr, "cannot read %s\n", wfile), 2;
    char **pc = malloc(sizeof(char *) * (size_t)N);
    int *pl = malloc(sizeof(int) * (size_t)N), np = 0;
    char line[256];
    while (np < N && fgets(line, sizeof line, f)) {
        int n = 0;
        while (line[n] && ((line[n] >= 'A' && line[n] <= 'Z') || (line[n] >= 'a' && line[n] <= 'z') ||
                           (line[n] >= '0' && line[n] <= '9') || line[n] == '_'))
            n++;
        if (!n || n > 40) continue;
        line[n] = 0;
        pc[np] = strdup(line);
        pl[np++] = n;
    }
    fclose(f);
    size_t pre = strlen(prefix);
    unsigned long long tried = 0;
    for (int k = 1; k <= K; k++) {
        int idx[MAXK] = {0};
        for (;;) {
            if (idx[0] % nshards == shard) {
                int len = (int)pre;
                for (int j = 0; j < k; j++) len += pl[idx[j]];
                if (len <= L) {
                    unsigned char name[256];
                    memcpy(name, prefix, pre);
                    int o = (int)pre;
                    for (int j = 0; j < k; j++) {
                        memcpy(name + o, pc[idx[j]], (size_t)pl[idx[j]]);
                        o += pl[idx[j]];
                    }
                    for (int g = 0; g < nshape; g++) {
                        size_t sl = strlen(shapes[g]), total = (size_t)o + sl;
                        if (total >= 135) continue;
                        union {
                            unsigned char b[200];
                            uint64_t w[25];
                        } blk;
                        memset(&blk, 0, sizeof blk);
                        memcpy(blk.b, name, (size_t)o);
                        memcpy(blk.b + o, shapes[g], sl);
                        blk.b[total] ^= 0x01;
                        blk.b[135] ^= 0x80;
                        keccakf(blk.w);
                        tried++;
                        for (int t = 0; t < nt; t++) {
                            if (blk.w[0] == tw[t][0] && blk.w[1] == tw[t][1] && blk.w[2] == tw[t][2] &&
                                blk.w[3] == tw[t][3] && !strcmp(tshape[t], shapes[g])) {
                                printf("HIT %.*s%s\n", o, (char *)name, shapes[g]);
                                fflush(stdout);
                                thit[t] = 1;
                                int all = 1;
                                for (int u = 0; u < nt; u++) all &= thit[u];
                                if (all && !keep) return 0;
                            }
                        }
                    }
                }
            }
            int j = k - 1;
            while (j >= 0) {
                if (++idx[j] < np) break;
                idx[j] = 0;
                j--;
            }
            if (j < 0) break;
        }
        fprintf(stderr, "k=%d done (%llu hashes)\n", k, tried);
    }
    int all = 1;
    for (int u = 0; u < nt; u++) all &= thit[u];
    return all ? 0 : 1;
}
