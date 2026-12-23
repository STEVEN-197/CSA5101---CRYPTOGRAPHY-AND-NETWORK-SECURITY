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

static long long modpowll(long long base, long long exponent, long long modulus) {
    long long result = 1 % modulus;
    base %= modulus;
    while (exponent > 0) {
        if (exponent & 1) result = result * base % modulus;
        base = base * base % modulus;
        exponent >>= 1;
    }
    return result;
}

static void exp_concept(int number) {
    switch (number) {
        case 20:
            puts("A flipped ciphertext bit in CBC corrupts the corresponding plaintext block and flips the matching bit in the next block; no later blocks are affected.");
            puts("A source plaintext bit error affects the current ciphertext block and all subsequent CBC ciphertext blocks.");
            break;
        case 26:
            puts("No. A new RSA key pair with the same modulus does not revoke the leaked factorization or old private key. Generate a new modulus and key pair, then replace certificates and keys.");
            break;
        case 27:
            puts("No. Textbook RSA is deterministic and each letter has only 26 possible encodings. Encrypt A through Z with the public key and use a ciphertext lookup table to recover the message.");
            break;
        case 28: {
            int q = read_int("Prime modulus q: "), g = read_int("Generator g: ");
            int xa = read_int("Alice secret x: "), xb = read_int("Bob secret x: ");
            if (q < 3 || g < 2 || g >= q || xa < 1 || xb < 1) {
                puts("Use q >= 3, 1 < g < q, and positive secret exponents.");
                break;
            }
            long long A = modpowll(g, xa, q), B = modpowll(g, xb, q);
            long long ka = modpowll(B, xa, q), kb = modpowll(A, xb, q);
            printf("Alice sends %lld; Bob sends %lld; shared key is %lld / %lld.\n", A, B, ka, kb);
            puts("Sending x^a mod q yields x_A^a and x_B^a; the independently computed values x_A*(x_B^a) and x_B*(x_A^a) are generally unequal. Use g^x mod q.");
            puts("Unauthenticated Diffie-Hellman is vulnerable to a man-in-the-middle attack. Discrete logarithms can recover secrets for weak parameters; use authenticated, standardized groups.");
            break;
        }
        case 29:
            puts("A 1024-bit Keccak rate has 16 lanes; the 576-bit capacity has 9 lanes. Without permutation, message absorption never changes the capacity lanes, so the answer is never.");
            break;
        case 30:
            puts("Let T=E_K(X). For X || (X XOR T), the second CBC input is (X XOR T) XOR T = X, so the final tag is E_K(X)=T.");
            break;
        case 31:
            puts("For 64-bit blocks Rb=0x1B; for 128-bit blocks Rb=0x87. Shift left within the block; if the old most-significant bit was 1, XOR Rb to reduce modulo the corresponding irreducible polynomial.");
            break;
        case 33:
            puts("DES has a 56-bit effective key and 64-bit blocks. This program accepts hex inputs and uses OpenSSL's legacy DES provider; DES is obsolete and must not protect real data.");
            break;
        case 34:
            puts("A mandatory padding block makes the encoded message length unambiguous and prevents the receiver from confusing a message ending in zero bits with padding.");
            break;
    }
}

static void exp_textbook_rsa(void) {
    exp_concept(27);
}

int main(void) {
    exp_textbook_rsa();
    return 0;
}
