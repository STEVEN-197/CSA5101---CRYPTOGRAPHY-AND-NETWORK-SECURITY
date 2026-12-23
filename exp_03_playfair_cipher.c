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

static void read_text(char *out, size_t size) {
    read_line("Text: ", out, size);
}

static int mod(int a, int m) {
    int r = a % m;
    return r < 0 ? r + m : r;
}

static void make_playfair(const char *keyword, char square[25]) {
    int used[26] = {0}, n = 0;
    for (size_t i = 0; keyword[i]; ++i) {
        int c = toupper((unsigned char)keyword[i]) - 'A';
        if (c >= 0 && c < 26) {
            if (c == 9) c = 8;
            if (!used[c]) square[n++] = (char)('A' + c), used[c] = 1;
        }
    }
    for (int c = 0; c < 26; ++c) {
        if (c == 9) continue;
        if (!used[c]) square[n++] = (char)('A' + c), used[c] = 1;
    }
}

static void playfair(const char *in, char *out, const char square[25], int decrypt) {
    char clean[2048], pairs[4096];
    int n = 0, k = 0;
    for (size_t i = 0; in[i]; ++i)
        if (isalpha((unsigned char)in[i])) {
            int c = toupper((unsigned char)in[i]) - 'A';
            clean[n++] = (char)('A' + (c == 9 ? 8 : c));
        }
    clean[n] = '\0';
    for (int i = 0; i < n;) {
        char a = clean[i++], b;
        if (i == n || clean[i] == a) b = 'X';
        else b = clean[i++];
        pairs[k++] = a;
        pairs[k++] = b;
    }
    for (int i = 0; i < k; i += 2) {
        int p1 = (int)(strchr(square, pairs[i]) - square);
        int p2 = (int)(strchr(square, pairs[i + 1]) - square);
        int r1 = p1 / 5, c1 = p1 % 5, r2 = p2 / 5, c2 = p2 % 5;
        if (r1 == r2) {
            pairs[i] = square[r1 * 5 + mod(c1 + (decrypt ? 4 : 1), 5)];
            pairs[i + 1] = square[r2 * 5 + mod(c2 + (decrypt ? 4 : 1), 5)];
        } else if (c1 == c2) {
            pairs[i] = square[mod(r1 + (decrypt ? 4 : 1), 5) * 5 + c1];
            pairs[i + 1] = square[mod(r2 + (decrypt ? 4 : 1), 5) * 5 + c2];
        } else {
            pairs[i] = square[r1 * 5 + c2];
            pairs[i + 1] = square[r2 * 5 + c1];
        }
    }
    pairs[k] = '\0';
    strcpy(out, pairs);
}

static void exp_playfair(int mode) {
    char text[2048], key[128], out[4096], square[25];
    if (mode == 3) {
        const char *given = "MFHI/JKUNOPQZVWXYELARGDSTBC";
        int n = 0;
        for (size_t i = 0; given[i]; ++i)
            if (isalpha((unsigned char)given[i]) && toupper((unsigned char)given[i]) != 'J')
                square[n++] = (char)toupper((unsigned char)given[i]);
        if (n != 25) {
            puts("Invalid supplied matrix.");
            return;
        }
    } else {
        read_line("Keyword: ", key, sizeof key);
        make_playfair(key, square);
    }
    read_text(text, sizeof text);
    if (mode == 1) {
        playfair(text, out, square, 1);
        printf("Decrypted: %s\n", out);
    } else {
        playfair(text, out, square, 0);
        printf("Encrypted: %s\n", out);
    }
    printf("Matrix:\n");
    for (int i = 0; i < 25; ++i) printf("%c%c", square[i], i % 5 == 4 ? '\n' : ' ');
}

int main(void) {
    exp_playfair(0);
    return 0;
}
