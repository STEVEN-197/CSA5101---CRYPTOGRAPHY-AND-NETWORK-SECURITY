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

static long long gcdll(long long a, long long b) {
    while (b) { long long t = a % b; a = b; b = t; }
    return a < 0 ? -a : a;
}

static void exp_gcd(void) {
    long long n = read_int("RSA modulus n: ");
    long long m = read_int("Plaintext block m: ");
    long long g = gcdll(n, m);
    if (g > 1 && g < n) printf("Factor found: gcd(m,n)=%lld; the other factor is %lld.\n", g, n / g);
    else puts("No nontrivial factor: gcd(m,n)=1 (or the block is a multiple of n).");
}

int main(void) {
    exp_gcd();
    return 0;
}
