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

static double english_score(const char *s) {
    static const double f[26] = {8.2,1.5,2.8,4.3,12.7,2.2,2.0,6.1,7.0,.2, .8,4.0,2.4,6.7,7.5,1.9,.1,6.0,6.3,9.1,2.8,1.0,2.4,.2,2.0,.1};
    static const char *bigrams[] = {"th","he","in","er","an","re","on","at","en","nd","ti","es","or","te","of","ed","is","it","al","ar","st","to","nt","ng","se","ha","as","ou","io","le","ve","co","me","de","hi","ri","ro","ic","ne","ea","ra","ce","li","ch","ll","be","ma","si","om","ur"};
    double score = 0;
    for (size_t i = 0; s[i]; ++i) {
        if (isalpha((unsigned char)s[i])) score += f[tolower((unsigned char)s[i]) - 'a'];
        else if (s[i] == ' ') score += 1.5;
        if (isalpha((unsigned char)s[i]) && isalpha((unsigned char)s[i + 1])) {
            char pair[3] = {(char)tolower((unsigned char)s[i]), (char)tolower((unsigned char)s[i + 1]), '\0'};
            for (size_t j = 0; j < sizeof bigrams / sizeof bigrams[0]; ++j)
                if (strcmp(pair, bigrams[j]) == 0) score += 3.0;
            if (pair[0] == 'q' && pair[1] != 'u') score -= 4.0;
        }
    }
    return score;
}

static void exp_additive_attack(void) {
    char text[2048], candidate[2048];
    read_text(text, sizeof text);
    int top = read_int("Top candidates (1-26): ");
    if (top < 1) top = 1;
    if (top > 26) top = 26;
    int shifts[26];
    double scores[26];
    for (int k = 0; k < 26; ++k) {
        shift_text(text, candidate, k, 1);
        shifts[k] = k;
        scores[k] = english_score(candidate);
    }
    for (int i = 0; i < 26; ++i)
        for (int j = i + 1; j < 26; ++j)
            if (scores[j] > scores[i]) {
                double ds = scores[i]; scores[i] = scores[j]; scores[j] = ds;
                int di = shifts[i]; shifts[i] = shifts[j]; shifts[j] = di;
            }
    for (int i = 0; i < top; ++i) {
        shift_text(text, candidate, shifts[i], 1);
        printf("shift=%d score=%.2f %s\n", shifts[i], scores[i], candidate);
    }
}

int main(void) {
    exp_additive_attack();
    return 0;
}
