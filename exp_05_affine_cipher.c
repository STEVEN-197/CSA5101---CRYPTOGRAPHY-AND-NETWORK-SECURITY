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

static int read_int(const char *prompt) {
    char line[128];
    read_line(prompt, line, sizeof line);
    return (int)strtol(line, NULL, 10);
}

static void read_text(char *out, size_t size) {
    read_line("Text: ", out, size);
}

static int mod(int a, int m) {
    int r = a % m;
    return r < 0 ? r + m : r;
}

static int inverse_mod(int a, int m) {
    for (int i = 1; i < m; ++i)
        if (mod(a * i, m) == 1) return i;
    return -1;
}

static void affine_text(const char *in, char *out, int a, int b, int decrypt) {
    int ai = inverse_mod(a, 26);
    size_t i;
    if (ai < 0) {
        out[0] = '\0';
        return;
    }
    for (i = 0; in[i]; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int p = c - base;
            out[i] = (char)(base + (decrypt ? mod(ai * (p - b), 26) : mod(a * p + b, 26)));
        } else out[i] = (char)c;
    }
    out[i] = '\0';
}

static void exp_affine(int mode) {
    if (mode == 5) {
        puts("b may be any integer modulo 26. a is valid exactly when gcd(a,26)=1.");
        puts("Allowed a modulo 26: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25.");
        return;
    }
    if (mode == 6) {
        puts("Assuming B maps to E and U maps to T, a=3 and b=15 modulo 26.");
        puts("This is a frequency-based candidate, not a proof without the ciphertext.");
        return;
    }
    char text[2048], out[2048];
    read_text(text, sizeof text);
    int a = read_int("a: "), b = read_int("b: ");
    int decrypt = read_int("Decrypt? (1 yes, 0 no): ");
    affine_text(text, out, a, b, decrypt);
    if (!out[0] && text[0]) puts("Invalid a: gcd(a,26) must equal 1.");
    else puts(out);
}

int main(void) {
    exp_affine(5);
    return 0;
}
