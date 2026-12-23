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

static void shift_text(const char *in, char *out, int key, int decrypt) {
    size_t i;
    for (i = 0; in[i]; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int shift = decrypt ? -key : key;
            out[i] = (char)(base + mod(c - base + shift, 26));
        } else out[i] = (char)c;
    }
    out[i] = '\0';
}

static void exp_caesar(int number) {
    char text[2048], out[2048];
    read_text(text, sizeof text);
    int key = read_int("Shift (1-25): ");
    if (key < 1 || key > 25) {
        puts("Shift must be between 1 and 25.");
        return;
    }
    int decrypt = number == 0 ? 0 : read_int("Decrypt? (1 yes, 0 no): ");
    shift_text(text, out, key, decrypt);
    printf("%s\n", out);
}

int main(void) {
    exp_caesar(0);
    return 0;
}
