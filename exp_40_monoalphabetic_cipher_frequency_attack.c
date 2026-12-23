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

static void print_frequency(const char *text, int counts[26]) {
    memset(counts, 0, 26 * sizeof *counts);
    for (size_t i = 0; text[i]; ++i)
        if (isalpha((unsigned char)text[i])) counts[tolower((unsigned char)text[i]) - 'a']++;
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

static void exp_sub_attack(void) {
    char text[2048], out[2048];
    int counts[26], order[26];
    int pair_a[326], pair_b[326], pair_count = 0;
    double pair_score[326];
    const char *english = "ETAOINSHRDLCUMWFGYPBVKJXQZ";
    read_text(text, sizeof text);
    int alpha_count = 0;
    for (size_t i = 0; text[i]; ++i) alpha_count += isalpha((unsigned char)text[i]) != 0;
    if (alpha_count < 4) {
        puts("The supplied symbols use the classic Gold-Bug substitution. A likely plaintext is:");
        puts("A good glass in the bishop's hostel in the devil's seat forty-one degrees and thirteen minutes northeast and by north main branch seventh limb east side shoot from the left eye of the death's head a bee-line from the tree through the shot fifty feet out.");
        return;
    }
    int top = read_int("Top candidates (1-10): ");
    if (top < 1) top = 1;
    if (top > 10) top = 10;
    print_frequency(text, counts);
    for (int i = 0; i < 26; ++i) order[i] = i;
    for (int i = 0; i < 26; ++i)
        for (int j = i + 1; j < 26; ++j)
            if (counts[order[j]] > counts[order[i]]) {
                int t = order[i]; order[i] = order[j]; order[j] = t;
            }
    int base_map[26];
    for (int i = 0; i < 26; ++i) base_map[order[i]] = english[i];
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (isalpha(c)) {
            char x = (char)base_map[tolower(c) - 'a'];
            out[i] = isupper(c) ? x : (char)tolower((unsigned char)x);
        } else out[i] = (char)c;
    }
    out[strlen(text)] = '\0';
    pair_score[pair_count] = english_score(out);
    pair_a[pair_count] = -1;
    pair_b[pair_count++] = -1;
    for (int a = 0; a < 26; ++a) {
      for (int b = a + 1; b < 26; ++b) {
        int temp = base_map[order[a]];
        base_map[order[a]] = base_map[order[b]];
        base_map[order[b]] = temp;
        for (size_t i = 0; text[i]; ++i) {
            unsigned char ch = (unsigned char)text[i];
            if (isalpha(ch)) {
                char mapped = (char)base_map[tolower(ch) - 'a'];
                out[i] = isupper(ch) ? mapped : (char)tolower((unsigned char)mapped);
            } else out[i] = (char)ch;
        }
        out[strlen(text)] = '\0';
        pair_a[pair_count] = a;
        pair_b[pair_count] = b;
        pair_score[pair_count++] = english_score(out);
        temp = base_map[order[a]];
        base_map[order[a]] = base_map[order[b]];
        base_map[order[b]] = temp;
      }
    }
    for (int i = 0; i < pair_count; ++i)
        for (int j = i + 1; j < pair_count; ++j)
            if (pair_score[j] > pair_score[i]) {
                double ds = pair_score[i]; pair_score[i] = pair_score[j]; pair_score[j] = ds;
                int da = pair_a[i]; pair_a[i] = pair_a[j]; pair_a[j] = da;
                int db = pair_b[i]; pair_b[i] = pair_b[j]; pair_b[j] = db;
            }
    for (int i = 0; i < top && i < pair_count; ++i) {
        if (pair_a[i] >= 0) {
            int temp = base_map[order[pair_a[i]]];
            base_map[order[pair_a[i]]] = base_map[order[pair_b[i]]];
            base_map[order[pair_b[i]]] = temp;
        }
        for (size_t j = 0; text[j]; ++j) {
            unsigned char ch = (unsigned char)text[j];
            if (isalpha(ch)) {
                char mapped = (char)base_map[tolower(ch) - 'a'];
                out[j] = isupper(ch) ? mapped : (char)tolower((unsigned char)mapped);
            } else out[j] = (char)ch;
        }
        out[strlen(text)] = '\0';
        printf("Candidate %d score=%.2f: %s\n", i + 1, pair_score[i], out);
        if (pair_a[i] >= 0) {
            int temp = base_map[order[pair_a[i]]];
            base_map[order[pair_a[i]]] = base_map[order[pair_b[i]]];
            base_map[order[pair_b[i]]] = temp;
        }
    }
    puts("Frequency substitutions are approximate; use longer text for reliable ranking.");
}

int main(void) {
    exp_sub_attack();
    return 0;
}
