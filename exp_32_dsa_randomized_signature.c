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

static void exp_dsa(void) {
    long long p = 23, q = 11, g = 4, x = 3, h = 9;
    long long nonces[2] = {2, 3};
    long long r[2], s[2];
    for (int i = 0; i < 2; ++i) {
        long long y = 1;
        for (long long j = 0; j < nonces[i]; ++j) y = y * g % p;
        r[i] = y % q;
        int ki = inverse_mod((int)nonces[i], (int)q);
        s[i] = (ki * (h + x * r[i])) % q;
    }
    printf("Toy DSA signatures for the same message: (%lld,%lld), (%lld,%lld)\n", r[0], s[0], r[1], s[1]);
    puts("A fresh secret nonce k produces a different DSA signature. Reusing or exposing k reveals the private signing key.");
    puts("RSA signatures with deterministic encoding repeat for the same key and message; use secure standardized encodings such as RSA-PSS.");
}

int main(void) {
    exp_dsa();
    return 0;
}
