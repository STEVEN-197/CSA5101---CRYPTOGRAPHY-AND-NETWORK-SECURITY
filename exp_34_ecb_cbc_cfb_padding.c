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

static void exp_padding(void) {
    puts("Padding is 1 followed by zero bits until the next complete block; always append padding, including a full block when the input already aligns.");
    puts("This makes message length recoverable and avoids ambiguity when the plaintext naturally ends with zero bits.");
}

static void exp_modes(void) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key[16] = {0}, iv[16] = {0}, in[2080], out[4096];
    char text[2048];
    read_text(text, sizeof text);
    int mode = read_int("Mode (1 ECB, 2 CBC, 3 CFB): ");
    if (mode < 1 || mode > 3) {
        puts("Select mode 1, 2, or 3.");
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    const EVP_CIPHER *cipher = mode == 1 ? EVP_aes_128_ecb() : mode == 2 ? EVP_aes_128_cbc() : EVP_aes_128_cfb128();
    size_t input_length = strlen(text);
    size_t padded_length = (input_length / 16 + 1) * 16;
    memcpy(in, text, input_length);
    memset(in + input_length, 0, padded_length - input_length);
    in[input_length] = 0x80;
    int n1 = 0, n2 = 0;
    if (!ctx || !EVP_EncryptInit_ex(ctx, cipher, NULL, key, mode == 1 ? NULL : iv) ||
        !EVP_CIPHER_CTX_set_padding(ctx, 0) ||
        !EVP_EncryptUpdate(ctx, out, &n1, in, (int)padded_length) ||
        !EVP_EncryptFinal_ex(ctx, out + n1, &n2)) {
        puts("Encryption failed.");
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    printf("Ciphertext (hex): ");
    for (int i = 0; i < n1 + n2; ++i) printf("%02x", out[i]);
    putchar('\n');
    EVP_CIPHER_CTX_free(ctx);
    exp_padding();
}

int main(void) {
    exp_modes();
    return 0;
}
