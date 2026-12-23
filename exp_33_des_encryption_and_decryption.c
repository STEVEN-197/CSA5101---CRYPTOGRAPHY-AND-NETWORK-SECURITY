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

static void exp_des(void) {
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_load(NULL, "legacy");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key[8], in[8], out[16];
    char keyhex[32], inhex[32];
    read_line("8-byte DES key as 16 hex digits: ", keyhex, sizeof keyhex);
    read_line("8-byte input block as 16 hex digits: ", inhex, sizeof inhex);
    for (int i = 0; i < 8; ++i) {
        unsigned int k, x;
        if (sscanf(keyhex + i * 2, "%2x", &k) != 1 || sscanf(inhex + i * 2, "%2x", &x) != 1) {
            puts("Invalid hex input.");
            EVP_CIPHER_CTX_free(ctx);
            OSSL_PROVIDER_unload(legacy);
            return;
        }
        key[i] = (unsigned char)k;
        in[i] = (unsigned char)x;
    }
    const EVP_CIPHER *cipher = EVP_des_ecb();
    if (!ctx || !cipher || !EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) ||
        !EVP_CIPHER_CTX_set_padding(ctx, 0)) {
        puts("DES is unavailable in this OpenSSL build.");
        EVP_CIPHER_CTX_free(ctx);
        OSSL_PROVIDER_unload(legacy);
        return;
    }
    int n1 = 0, n2 = 0;
    if (!EVP_EncryptUpdate(ctx, out, &n1, in, 8) || !EVP_EncryptFinal_ex(ctx, out + n1, &n2)) {
        puts("DES encryption failed.");
        EVP_CIPHER_CTX_free(ctx);
        OSSL_PROVIDER_unload(legacy);
        return;
    }
    printf("Ciphertext: ");
    for (int i = 0; i < n1 + n2; ++i) printf("%02x", out[i]);
    puts("");
    EVP_CIPHER_CTX_reset(ctx);
    EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_DecryptUpdate(ctx, out, &n1, out, 8);
    EVP_DecryptFinal_ex(ctx, out + n1, &n2);
    printf("Decrypted: ");
    for (int i = 0; i < 8; ++i) printf("%02x", out[i]);
    puts("");
    EVP_CIPHER_CTX_free(ctx);
    OSSL_PROVIDER_unload(legacy);
}

int main(void) {
    exp_des();
    return 0;
}
