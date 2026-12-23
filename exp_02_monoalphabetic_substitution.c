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

static void exp_substitution(int keyword_mode) {
    char text[2048], key[128], alphabet[27], map[27], out[2048];
    int used[26] = {0};
    read_text(text, sizeof text);
    read_line(keyword_mode ? "Keyword: " : "Cipher alphabet (26 unique letters): ", key, sizeof key);
    int n = 0;
    for (size_t i = 0; key[i]; ++i) {
        if (isalpha((unsigned char)key[i])) {
            int c = tolower((unsigned char)key[i]) - 'a';
            if (!used[c]) {
                map[n++] = (char)('A' + c);
                used[c] = 1;
            }
        }
    }
    if (keyword_mode) {
        for (int c = 0; c < 26; ++c)
            if (!used[c]) map[n++] = (char)('A' + c);
    } else if (n != 26) {
        puts("Cipher alphabet must contain 26 unique letters.");
        return;
    }
    map[26] = '\0';
    for (int i = 0; i < 26; ++i) alphabet[i] = (char)('A' + i);
    alphabet[26] = '\0';
    printf("Plain:  %s\nCipher: %s\n", alphabet, map);
    int decrypt = read_int("Decrypt? (1 yes, 0 no): ");
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (isalpha(c)) {
            int idx = tolower(c) - 'a';
            char replacement = decrypt ? alphabet[strchr(map, toupper(c)) - map] : map[idx];
            out[i] = isupper(c) ? replacement : (char)tolower((unsigned char)replacement);
        } else out[i] = (char)c;
    }
    out[strlen(text)] = '\0';
    printf("%s\n", out);
}

int main(void) {
    exp_substitution(0);
    return 0;
}
