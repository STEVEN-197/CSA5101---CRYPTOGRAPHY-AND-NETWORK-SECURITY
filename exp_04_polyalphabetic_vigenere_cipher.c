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

static void exp_vigenere(int fixed) {
    char text[2048], key[2048], out[2048];
    static const int sample_key[13] = {9, 0, 1, 7, 23, 15, 21, 14, 11, 11, 2, 8, 9};
    if (fixed) {
        strcpy(text, "send more money");
        int index = 0;
        for (size_t i = 0; text[i]; ++i) {
            if (isalpha((unsigned char)text[i])) {
                int base = isupper((unsigned char)text[i]) ? 'A' : 'a';
                int value = text[i] - base;
                int shift = sample_key[index++ % 13];
                out[i] = (char)(base + (fixed == 1 ? mod(value + shift, 26) : mod(value - shift, 26)));
            } else out[i] = text[i];
        }
        out[strlen(text)] = '\0';
        printf("%s\n", out);
        if (fixed == 1) {
            puts("A key stream that decrypts the letters to cashnotneeded is 25 4 22 3 22 15 19 5 19 21 12 8 4.");
            puts("Spaces are not encrypted; reformat the recovered letters as: cash not needed.");
        }
        return;
    }
    read_line("Key (letters): ", key, sizeof key);
    if (!*key) {
        puts("Key cannot be empty.");
        return;
    }
    int decrypt = read_int("Decrypt? (1 yes, 0 no): ");
    size_t j = 0;
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int shift = tolower((unsigned char)key[j++ % strlen(key)]) - 'a';
            out[i] = (char)(base + mod(c - base + (decrypt ? -shift : shift), 26));
        } else out[i] = (char)c;
    }
    out[strlen(text)] = '\0';
    puts(out);
}

int main(void) {
    exp_vigenere(0);
    return 0;
}
