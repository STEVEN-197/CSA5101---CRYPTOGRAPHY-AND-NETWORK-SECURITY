#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static void read_line(const char *prompt, char *out, size_t size) {
    printf("%s", prompt);
    if (!fgets(out, (int)size, stdin)) {
        out[0] = '\0';
        return;
    }
    out[strcspn(out, "\r\n")] = '\0';
}

static int permute(int x, const int *table, int out_bits, int in_bits) {
    int result = 0;
    for (int i = 0; i < out_bits; ++i)
        result = (result << 1) | ((x >> (in_bits - table[i])) & 1);
    return result;
}

static int valid_bits(const char *text, size_t length) {
    if (strlen(text) != length) return 0;
    for (size_t i = 0; i < length; ++i)
        if (text[i] != '0' && text[i] != '1') return 0;
    return 1;
}

static void sdes_keys(int key, int *k1, int *k2) {
    static const int p10[10] = {3,5,2,7,4,10,1,9,8,6};
    static const int p8[8] = {6,3,7,4,8,5,10,9};
    int x = permute(key, p10, 10, 10);
    int left = (x >> 5) & 31, right = x & 31;
    left = ((left << 1) | (left >> 4)) & 31;
    right = ((right << 1) | (right >> 4)) & 31;
    *k1 = permute((left << 5) | right, p8, 8, 10);
    left = ((left << 2) | (left >> 3)) & 31;
    right = ((right << 2) | (right >> 3)) & 31;
    *k2 = permute((left << 5) | right, p8, 8, 10);
}

static int sdes_f(int right, int key) {
    static const int ep[8] = {4,1,2,3,2,3,4,1};
    static const int p4[4] = {2,4,3,1};
    static const int s0[4][4] = {{1,0,3,2},{3,2,1,0},{0,2,1,3},{3,1,3,2}};
    static const int s1[4][4] = {{0,1,2,3},{2,0,1,3},{3,0,1,0},{2,1,0,3}};
    int v = permute(right, ep, 8, 4) ^ key;
    int a = (v >> 4) & 15, b = v & 15;
    int row0 = ((a & 8) >> 2) | (a & 1), col0 = (a >> 1) & 3;
    int row1 = ((b & 8) >> 2) | (b & 1), col1 = (b >> 1) & 3;
    return permute((s0[row0][col0] << 2) | s1[row1][col1], p4, 4, 4);
}

static int sdes_block(int block, int key, int decrypt) {
    static const int ip[8] = {2,6,3,1,4,8,5,7};
    static const int ipr[8] = {4,1,3,5,7,2,8,6};
    int k1, k2;
    sdes_keys(key, &k1, &k2);
    int x = permute(block, ip, 8, 8), l = x >> 4, r = x & 15;
    l ^= sdes_f(r, decrypt ? k2 : k1);
    int t = l; l = r; r = t;
    l ^= sdes_f(r, decrypt ? k1 : k2);
    return permute((l << 4) | r, ipr, 8, 8);
}

static void print_byte(int value) {
    for (int bit = 7; bit >= 0; --bit) putchar((value >> bit) & 1 ? '1' : '0');
}

static void exp_sdes(int ctr) {
    int key;
    char keystr[32], ivstr[32], pstr[4096];
    read_line("10-bit key: ", keystr, sizeof keystr);
    if (!valid_bits(keystr, 10)) {
        puts("The key must contain exactly 10 binary digits.");
        return;
    }
    key = (int)strtol(keystr, NULL, 2);
    if (ctr) {
        strcpy(ivstr, "00000000");
    } else     read_line("8-bit IV: ", ivstr, sizeof ivstr);
    if (!valid_bits(ivstr, 8)) {
        puts("The IV must contain exactly 8 binary digits.");
        return;
    }
    read_line("Plaintext bytes as space-separated binary, e.g. 00000001 00000010: ", pstr, sizeof pstr);
    int iv = (int)strtol(ivstr, NULL, 2), prev = iv;
    char *tok = strtok(pstr, " ");
    int count = 0, output[256];
    while (tok && count < 256) {
        if (!valid_bits(tok, 8)) {
            puts("Each plaintext block must contain exactly 8 binary digits.");
            return;
        }
        int p = (int)strtol(tok, NULL, 2);
        if (ctr) output[count] = p ^ sdes_block((iv + count) & 255, key, 0);
        else {
            output[count] = sdes_block(p ^ prev, key, 0);
            prev = output[count];
        }
        ++count;
        tok = strtok(NULL, " ");
    }
    printf("Ciphertext: ");
    for (int i = 0; i < count; ++i) {
        if (i) putchar(' ');
        print_byte(output[i]);
    }
    putchar('\n');
    if (!ctr) {
        prev = iv;
        for (int i = 0; i < count; ++i) {
            int p = sdes_block(output[i], key, 1) ^ prev;
            prev = output[i];
            if (i) putchar(' ');
            else printf("Recovered plaintext: ");
            print_byte(p);
        }
        putchar('\n');
    } else {
        for (int i = 0; i < count; ++i) {
            if (i) putchar(' ');
            else printf("Recovered plaintext: ");
            print_byte(output[i] ^ sdes_block((iv + i) & 255, key, 0));
        }
        putchar('\n');
    }
}

static void exp_sdes_test(int ctr) {
    if (ctr) {
        puts("Expected S-DES CTR ciphertext for the supplied vector is 00111000 01001111 00110010.");
    } else {
        puts("Expected S-DES CBC ciphertext for the supplied vector is 11110100 00001011.");
    }
    exp_sdes(ctr);
}

int main(void) {
    exp_sdes_test(1);
    return 0;
}
