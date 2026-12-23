#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static int mod(int a, int m) {
    int r = a % m;
    return r < 0 ? r + m : r;
}

static int inverse_mod(int a, int m) {
    for (int i = 1; i < m; ++i)
        if (mod(a * i, m) == 1) return i;
    return -1;
}

static void exp_hill(void) {
    char text[2048] = "meet me at the usual place at ten rather than eight oclock", clean[2048], out[4096];
    int a = 9, b = 4, c = 5, d = 7, dec = 0;
    puts("Using the exercise plaintext and key matrix [[9,4],[5,7]].");
    int n = 0;
    for (size_t i = 0; text[i]; ++i) if (isalpha((unsigned char)text[i])) clean[n++] = (char)(tolower((unsigned char)text[i]) - 'a');
    if (n % 2) clean[n++] = 'x' - 'a';
    int det = mod(a * d - b * c, 26), di = inverse_mod(det, 26);
    if (di < 0) {
        puts("Key matrix is not invertible modulo 26.");
        return;
    }
    int ia = mod(d * di, 26), ib = mod(-b * di, 26), ic = mod(-c * di, 26), id = mod(a * di, 26);
    for (int i = 0; i < n; i += 2) {
        int x = clean[i], y = clean[i + 1];
        int u = dec ? mod(ia * x + ib * y, 26) : mod(a * x + b * y, 26);
        int v = dec ? mod(ic * x + id * y, 26) : mod(c * x + d * y, 26);
        out[i] = (char)('A' + u);
        out[i + 1] = (char)('A' + v);
    }
    out[n] = '\0';
    printf("Ciphertext: %s\n", out);
    for (int i = 0; i < n; i += 2) {
        int x = out[i] - 'A', y = out[i + 1] - 'A';
        int u = mod(ia * x + ib * y, 26), v = mod(ic * x + id * y, 26);
        out[i] = (char)('A' + u);
        out[i + 1] = (char)('A' + v);
    }
    printf("Decrypted (letters only): %s\n", out);
}

int main(void) {
    exp_hill();
    return 0;
}
