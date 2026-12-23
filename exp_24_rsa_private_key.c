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

static void exp_rsa(void) {
    int n = 3599, e = 31, p = 0, q = 0;
    for (int i = 2; i * i <= n; ++i)
        if (n % i == 0) { p = i; q = n / i; break; }
    int phi = (p - 1) * (q - 1), d = inverse_mod(e, phi);
    printf("p=%d q=%d phi(n)=%d d=%d\n", p, q, phi, d);
}

int main(void) {
    exp_rsa();
    return 0;
}
