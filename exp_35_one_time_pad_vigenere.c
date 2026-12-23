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

static void exp_otp_stream(void) {
    char text[2048], keyline[4096], out[2048];
    int key[2048], n = 0;
    read_text(text, sizeof text);
    read_line("Key stream integers (space-separated, one per letter): ", keyline, sizeof keyline);
    char *token = strtok(keyline, " ,");
    while (token && n < 2048) {
        key[n++] = mod((int)strtol(token, NULL, 10), 26);
        token = strtok(NULL, " ,");
    }
    int decrypt = read_int("Decrypt? (1 yes, 0 no): ");
    int j = 0;
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (isalpha(c)) {
            if (j >= n) {
                puts("Key stream is shorter than the number of letters.");
                return;
            }
            int base = isupper(c) ? 'A' : 'a';
            out[i] = (char)(base + mod(c - base + (decrypt ? -key[j] : key[j]), 26));
            ++j;
        } else out[i] = (char)c;
    }
    out[strlen(text)] = '\0';
    puts(out);
    if (j != n) puts("Unused key stream values were ignored.");
}

int main(void) {
    exp_otp_stream();
    return 0;
}
