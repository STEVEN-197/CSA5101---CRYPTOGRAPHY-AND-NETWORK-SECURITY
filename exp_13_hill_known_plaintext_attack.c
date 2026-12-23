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

static int mod(int a, int m) {
    int r = a % m;
    return r < 0 ? r + m : r;
}

static int inverse_mod(int a, int m) {
    for (int i = 1; i < m; ++i)
        if (mod(a * i, m) == 1) return i;
    return -1;
}

static void exp_hill_known(void) {
    int p1 = read_int("Known plaintext block 1 first letter (0-25): ");
    int p2 = read_int("Known plaintext block 1 second letter (0-25): ");
    int p3 = read_int("Known plaintext block 2 first letter (0-25): ");
    int p4 = read_int("Known plaintext block 2 second letter (0-25): ");
    int c1 = read_int("Ciphertext block 1 first letter (0-25): ");
    int c2 = read_int("Ciphertext block 1 second letter (0-25): ");
    int c3 = read_int("Ciphertext block 2 first letter (0-25): ");
    int c4 = read_int("Ciphertext block 2 second letter (0-25): ");
    int det = mod(p1 * p4 - p2 * p3, 26), inv = inverse_mod(det, 26);
    if (inv < 0) {
        puts("The plaintext block matrix is not invertible modulo 26; provide different blocks.");
        return;
    }
    int a = mod((c1 * p4 - c3 * p2) * inv, 26);
    int b = mod((c1 * -p3 + c3 * p1) * inv, 26);
    int c = mod((c2 * p4 - c4 * p2) * inv, 26);
    int d = mod((c2 * -p3 + c4 * p1) * inv, 26);
    printf("Recovered key matrix: [[%d,%d],[%d,%d]]\n", a, b, c, d);
}

int main(void) {
    exp_hill_known();
    return 0;
}
