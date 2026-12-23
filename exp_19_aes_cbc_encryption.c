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

static void exp_aes_cbc(void) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key[16] = {0}, iv[16] = {0}, out[2080];
    int out1 = 0, out2 = 0;
    char text[2048];
    read_text(text, sizeof text);
    if (!ctx || !EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) ||
        !EVP_EncryptUpdate(ctx, out, &out1, (unsigned char *)text, (int)strlen(text)) ||
        !EVP_EncryptFinal_ex(ctx, out + out1, &out2)) {
        puts("AES-CBC encryption failed.");
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    printf("AES-128-CBC ciphertext (hex): ");
    for (int i = 0; i < out1 + out2; ++i) printf("%02x", out[i]);
    putchar('\n');
    EVP_CIPHER_CTX_free(ctx);
}

static void exp_security_performance(void) {
    puts("Security choice: 3DES rather than DES; modern deployments should use AES.");
    puts("Performance choice: single DES is faster than 3DES, but DES is insecure and should not be used.");
}

int main(void) {
    exp_security_performance();
    exp_aes_cbc();
    return 0;
}
