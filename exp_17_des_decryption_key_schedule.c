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

static int parse_des_key(uint64_t *key) {
    char keyhex[32];
    read_line("64-bit DES key as 16 hex digits: ", keyhex, sizeof keyhex);
    if (strlen(keyhex) != 16) return 0;
    char *end = NULL;
    *key = strtoull(keyhex, &end, 16);
    return end && *end == '\0';
}

static uint64_t permute64(uint64_t value, const int *table, int out_bits, int in_bits) {
    uint64_t result = 0;
    for (int i = 0; i < out_bits; ++i)
        result = (result << 1) | ((value >> (in_bits - table[i])) & 1);
    return result;
}

static void des_subkeys(uint64_t key, uint64_t subkeys[16]) {
    static const int pc1[56] = {
        57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
        63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4
    };
    static const int pc2[48] = {
        14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
        41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
    };
    static const int shifts[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
    uint64_t perm = permute64(key, pc1, 56, 64);
    uint32_t c = (uint32_t)(perm >> 28), d = (uint32_t)(perm & 0x0fffffff);
    for (int i = 0; i < 16; ++i) {
        int s = shifts[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0fffffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fffffff;
        subkeys[i] = permute64(((uint64_t)c << 28) | d, pc2, 48, 56);
    }
}

static void exp_des_schedule(void) {
    uint64_t key, subkeys[16];
    if (!parse_des_key(&key)) {
        puts("Invalid key. Enter exactly 16 hexadecimal digits.");
        return;
    }
    des_subkeys(key, subkeys);
    puts("DES decryption round keys:");
    for (int i = 15; i >= 0; --i) printf("K%-2d %012llX\n", i + 1, (unsigned long long)subkeys[i]);
}

int main(void) {
    exp_des_schedule();
    return 0;
}
