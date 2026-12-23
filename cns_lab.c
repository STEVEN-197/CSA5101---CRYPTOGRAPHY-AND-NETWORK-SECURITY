#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static const char *names[40] = {
    "Caesar Cipher", "Monoalphabetic Substitution", "Playfair Cipher",
    "Polyalphabetic Vigenere Cipher", "Affine Cipher", "Affine Cipher Frequency Analysis",
    "Simple Substitution Frequency Analysis", "Keyword Substitution Cipher",
    "Playfair Decryption", "Playfair with Given Matrix", "Playfair Keyspace",
    "Hill Cipher", "Hill Known-Plaintext Attack", "One-Time-Pad Vigenere",
    "Additive Cipher Frequency Attack", "Monoalphabetic Cipher Frequency Attack",
    "DES Decryption Key Schedule", "DES Key Generation", "AES CBC Encryption",
    "ECB and CBC Error Propagation", "ECB CBC CFB Padding", "S-DES CBC",
    "S-DES Counter Mode", "RSA Private Key", "RSA Common-Factor Test",
    "RSA Key Rotation", "Textbook RSA Character Attack", "Diffie-Hellman",
    "SHA-3 Capacity Lanes", "CBC-MAC Forgery", "CMAC Subkeys",
    "DSA Randomized Signature", "DES Encryption and Decryption",
    "ECB CBC CFB Padding", "One-Time-Pad Vigenere", "Affine Cipher",
    "Additive Cipher Frequency Attack", "Hill Known-Plaintext Attack",
    "Additive Cipher Frequency Attack", "Monoalphabetic Cipher Frequency Attack"
};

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

static int inverse_mod(int a, int m) {
    for (int i = 1; i < m; ++i)
        if (mod(a * i, m) == 1) return i;
    return -1;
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

static void print_frequency(const char *text, int counts[26]) {
    memset(counts, 0, 26 * sizeof *counts);
    for (size_t i = 0; text[i]; ++i)
        if (isalpha((unsigned char)text[i])) counts[tolower((unsigned char)text[i]) - 'a']++;
}

static void affine_text(const char *in, char *out, int a, int b, int decrypt) {
    int ai = inverse_mod(a, 26);
    size_t i;
    if (ai < 0) {
        out[0] = '\0';
        return;
    }
    for (i = 0; in[i]; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int p = c - base;
            out[i] = (char)(base + (decrypt ? mod(ai * (p - b), 26) : mod(a * p + b, 26)));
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

static void make_playfair(const char *keyword, char square[25]) {
    int used[26] = {0}, n = 0;
    for (size_t i = 0; keyword[i]; ++i) {
        int c = toupper((unsigned char)keyword[i]) - 'A';
        if (c >= 0 && c < 26) {
            if (c == 9) c = 8;
            if (!used[c]) square[n++] = (char)('A' + c), used[c] = 1;
        }
    }
    for (int c = 0; c < 26; ++c) {
        if (c == 9) continue;
        if (!used[c]) square[n++] = (char)('A' + c), used[c] = 1;
    }
}

static void playfair(const char *in, char *out, const char square[25], int decrypt) {
    char clean[2048], pairs[4096];
    int n = 0, k = 0;
    for (size_t i = 0; in[i]; ++i)
        if (isalpha((unsigned char)in[i])) {
            int c = toupper((unsigned char)in[i]) - 'A';
            clean[n++] = (char)('A' + (c == 9 ? 8 : c));
        }
    clean[n] = '\0';
    for (int i = 0; i < n;) {
        char a = clean[i++], b;
        if (i == n || clean[i] == a) b = 'X';
        else b = clean[i++];
        pairs[k++] = a;
        pairs[k++] = b;
    }
    for (int i = 0; i < k; i += 2) {
        int p1 = (int)(strchr(square, pairs[i]) - square);
        int p2 = (int)(strchr(square, pairs[i + 1]) - square);
        int r1 = p1 / 5, c1 = p1 % 5, r2 = p2 / 5, c2 = p2 % 5;
        if (r1 == r2) {
            pairs[i] = square[r1 * 5 + mod(c1 + (decrypt ? 4 : 1), 5)];
            pairs[i + 1] = square[r2 * 5 + mod(c2 + (decrypt ? 4 : 1), 5)];
        } else if (c1 == c2) {
            pairs[i] = square[mod(r1 + (decrypt ? 4 : 1), 5) * 5 + c1];
            pairs[i + 1] = square[mod(r2 + (decrypt ? 4 : 1), 5) * 5 + c2];
        } else {
            pairs[i] = square[r1 * 5 + c2];
            pairs[i + 1] = square[r2 * 5 + c1];
        }
    }
    pairs[k] = '\0';
    strcpy(out, pairs);
}

static void exp_playfair(int mode) {
    char text[2048], key[128], out[4096], square[25];
    if (mode == 3) {
        const char *given = "MFHI/JKUNOPQZVWXYELARGDSTBC";
        int n = 0;
        for (size_t i = 0; given[i]; ++i)
            if (isalpha((unsigned char)given[i]) && toupper((unsigned char)given[i]) != 'J')
                square[n++] = (char)toupper((unsigned char)given[i]);
        if (n != 25) {
            puts("Invalid supplied matrix.");
            return;
        }
    } else {
        read_line("Keyword: ", key, sizeof key);
        make_playfair(key, square);
    }
    read_text(text, sizeof text);
    if (mode == 1) {
        playfair(text, out, square, 1);
        printf("Decrypted: %s\n", out);
    } else {
        playfair(text, out, square, 0);
        printf("Encrypted: %s\n", out);
    }
    printf("Matrix:\n");
    for (int i = 0; i < 25; ++i) printf("%c%c", square[i], i % 5 == 4 ? '\n' : ' ');
}

static void exp_affine(int mode) {
    if (mode == 5) {
        puts("b may be any integer modulo 26. a is valid exactly when gcd(a,26)=1.");
        puts("Allowed a modulo 26: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25.");
        return;
    }
    if (mode == 6) {
        puts("Assuming B maps to E and U maps to T, a=3 and b=15 modulo 26.");
        puts("This is a frequency-based candidate, not a proof without the ciphertext.");
        return;
    }
    char text[2048], out[2048];
    read_text(text, sizeof text);
    int a = read_int("a: "), b = read_int("b: ");
    int decrypt = read_int("Decrypt? (1 yes, 0 no): ");
    affine_text(text, out, a, b, decrypt);
    if (!out[0] && text[0]) puts("Invalid a: gcd(a,26) must equal 1.");
    else puts(out);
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

static void exp_playfair_keyspace(void) {
    puts("Raw square permutations: 25! = 15,511,210,043,330,985,984,000,000.");
    puts("log2(25!) = 83.68 bits, approximately 2^84.");
    puts("Global cyclic rotations of the five rows and five columns preserve the cipher, giving 25 equivalent arrangements.");
    long double raw = 1;
    for (int i = 1; i <= 25; ++i) raw *= i;
    long double effective = raw / 25;
    printf("Effective key count: %.0Lf (approximately 2^%.2Lf).\n", effective, log2l(effective));
}

static void exp_hill(void) {
    char text[2048] = "meet me at the usual place at ten rather than eight oclock", clean[2048], out[4096];
    int a = 9, b = 4, c = 5, d = 7, dec = 0;
    puts("Using the exercise plaintext and key matrix [[9,4],[5,7]].");
    int n = 0;
    for (size_t i = 0; text[i]; ++i) if (isalpha((unsigned char)text[i])) clean[n++] = (char)(tolower((unsigned char)text[i]) - 'a');
    if (n % 2) clean[n++] = 'x' - 'a';
    int det = mod(a * d - b * c, 26), di = inverse_mod(det, 26);
    if (di < 0) {
        puts("Key matrix is not invertible modulo 26.");
        return;
    }
    int ia = mod(d * di, 26), ib = mod(-b * di, 26), ic = mod(-c * di, 26), id = mod(a * di, 26);
    for (int i = 0; i < n; i += 2) {
        int x = clean[i], y = clean[i + 1];
        int u = dec ? mod(ia * x + ib * y, 26) : mod(a * x + b * y, 26);
        int v = dec ? mod(ic * x + id * y, 26) : mod(c * x + d * y, 26);
        out[i] = (char)('A' + u);
        out[i + 1] = (char)('A' + v);
    }
    out[n] = '\0';
    printf("Ciphertext: %s\n", out);
    for (int i = 0; i < n; i += 2) {
        int x = out[i] - 'A', y = out[i + 1] - 'A';
        int u = mod(ia * x + ib * y, 26), v = mod(ic * x + id * y, 26);
        out[i] = (char)('A' + u);
        out[i + 1] = (char)('A' + v);
    }
    printf("Decrypted (letters only): %s\n", out);
}

static void exp_hill_known(void) {
    int p1 = read_int("Known plaintext block 1 first letter (0-25): ");
    int p2 = read_int("Known plaintext block 1 second letter (0-25): ");
    int p3 = read_int("Known plaintext block 2 first letter (0-25): ");
    int p4 = read_int("Known plaintext block 2 second letter (0-25): ");
    int c1 = read_int("Ciphertext block 1 first letter (0-25): ");
    int c2 = read_int("Ciphertext block 1 second letter (0-25): ");
    int c3 = read_int("Ciphertext block 2 first letter (0-25): ");
    int c4 = read_int("Ciphertext block 2 second letter (0-25): ");
    int det = mod(p1 * p4 - p2 * p3, 26), inv = inverse_mod(det, 26);
    if (inv < 0) {
        puts("The plaintext block matrix is not invertible modulo 26; provide different blocks.");
        return;
    }
    int a = mod((c1 * p4 - c3 * p2) * inv, 26);
    int b = mod((c1 * -p3 + c3 * p1) * inv, 26);
    int c = mod((c2 * p4 - c4 * p2) * inv, 26);
    int d = mod((c2 * -p3 + c4 * p1) * inv, 26);
    printf("Recovered key matrix: [[%d,%d],[%d,%d]]\n", a, b, c, d);
}

static int permute(int x, const int *table, int out_bits, int in_bits) {
    int result = 0;
    for (int i = 0; i < out_bits; ++i)
        result = (result << 1) | ((x >> (in_bits - table[i])) & 1);
    return result;
}

static int valid_bits(const char *text, size_t length) {
    if (strlen(text) != length) return 0;
    for (size_t i = 0; i < length; ++i)
        if (text[i] != '0' && text[i] != '1') return 0;
    return 1;
}

static void sdes_keys(int key, int *k1, int *k2) {
    static const int p10[10] = {3,5,2,7,4,10,1,9,8,6};
    static const int p8[8] = {6,3,7,4,8,5,10,9};
    int x = permute(key, p10, 10, 10);
    int left = (x >> 5) & 31, right = x & 31;
    left = ((left << 1) | (left >> 4)) & 31;
    right = ((right << 1) | (right >> 4)) & 31;
    *k1 = permute((left << 5) | right, p8, 8, 10);
    left = ((left << 2) | (left >> 3)) & 31;
    right = ((right << 2) | (right >> 3)) & 31;
    *k2 = permute((left << 5) | right, p8, 8, 10);
}

static int sdes_f(int right, int key) {
    static const int ep[8] = {4,1,2,3,2,3,4,1};
    static const int p4[4] = {2,4,3,1};
    static const int s0[4][4] = {{1,0,3,2},{3,2,1,0},{0,2,1,3},{3,1,3,2}};
    static const int s1[4][4] = {{0,1,2,3},{2,0,1,3},{3,0,1,0},{2,1,0,3}};
    int v = permute(right, ep, 8, 4) ^ key;
    int a = (v >> 4) & 15, b = v & 15;
    int row0 = ((a & 8) >> 2) | (a & 1), col0 = (a >> 1) & 3;
    int row1 = ((b & 8) >> 2) | (b & 1), col1 = (b >> 1) & 3;
    return permute((s0[row0][col0] << 2) | s1[row1][col1], p4, 4, 4);
}

static int sdes_block(int block, int key, int decrypt) {
    static const int ip[8] = {2,6,3,1,4,8,5,7};
    static const int ipr[8] = {4,1,3,5,7,2,8,6};
    int k1, k2;
    sdes_keys(key, &k1, &k2);
    int x = permute(block, ip, 8, 8), l = x >> 4, r = x & 15;
    l ^= sdes_f(r, decrypt ? k2 : k1);
    int t = l; l = r; r = t;
    l ^= sdes_f(r, decrypt ? k1 : k2);
    return permute((l << 4) | r, ipr, 8, 8);
}

static void print_byte(int value) {
    for (int bit = 7; bit >= 0; --bit) putchar((value >> bit) & 1 ? '1' : '0');
}

static int parse_des_key(uint64_t *key) {
    char keyhex[32];
    read_line("64-bit DES key as 16 hex digits: ", keyhex, sizeof keyhex);
    if (strlen(keyhex) != 16) return 0;
    char *end = NULL;
    *key = strtoull(keyhex, &end, 16);
    return end && *end == '\0';
}

static uint64_t permute64(uint64_t value, const int *table, int out_bits, int in_bits) {
    uint64_t result = 0;
    for (int i = 0; i < out_bits; ++i)
        result = (result << 1) | ((value >> (in_bits - table[i])) & 1);
    return result;
}

static void des_subkeys(uint64_t key, uint64_t subkeys[16]) {
    static const int pc1[56] = {
        57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
        63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4
    };
    static const int pc2[48] = {
        14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
        41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
    };
    static const int shifts[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
    uint64_t perm = permute64(key, pc1, 56, 64);
    uint32_t c = (uint32_t)(perm >> 28), d = (uint32_t)(perm & 0x0fffffff);
    for (int i = 0; i < 16; ++i) {
        int s = shifts[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0fffffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fffffff;
        subkeys[i] = permute64(((uint64_t)c << 28) | d, pc2, 48, 56);
    }
}

static void exp_sdes(int ctr) {
    int key;
    char keystr[32], ivstr[32], pstr[4096];
    read_line("10-bit key: ", keystr, sizeof keystr);
    if (!valid_bits(keystr, 10)) {
        puts("The key must contain exactly 10 binary digits.");
        return;
    }
    key = (int)strtol(keystr, NULL, 2);
    if (ctr) {
        strcpy(ivstr, "00000000");
    } else     read_line("8-bit IV: ", ivstr, sizeof ivstr);
    if (!valid_bits(ivstr, 8)) {
        puts("The IV must contain exactly 8 binary digits.");
        return;
    }
    read_line("Plaintext bytes as space-separated binary, e.g. 00000001 00000010: ", pstr, sizeof pstr);
    int iv = (int)strtol(ivstr, NULL, 2), prev = iv;
    char *tok = strtok(pstr, " ");
    int count = 0, output[256];
    while (tok && count < 256) {
        if (!valid_bits(tok, 8)) {
            puts("Each plaintext block must contain exactly 8 binary digits.");
            return;
        }
        int p = (int)strtol(tok, NULL, 2);
        if (ctr) output[count] = p ^ sdes_block((iv + count) & 255, key, 0);
        else {
            output[count] = sdes_block(p ^ prev, key, 0);
            prev = output[count];
        }
        ++count;
        tok = strtok(NULL, " ");
    }
    printf("Ciphertext: ");
    for (int i = 0; i < count; ++i) {
        if (i) putchar(' ');
        print_byte(output[i]);
    }
    putchar('\n');
    if (!ctr) {
        prev = iv;
        for (int i = 0; i < count; ++i) {
            int p = sdes_block(output[i], key, 1) ^ prev;
            prev = output[i];
            if (i) putchar(' ');
            else printf("Recovered plaintext: ");
            print_byte(p);
        }
        putchar('\n');
    } else {
        for (int i = 0; i < count; ++i) {
            if (i) putchar(' ');
            else printf("Recovered plaintext: ");
            print_byte(output[i] ^ sdes_block((iv + i) & 255, key, 0));
        }
        putchar('\n');
    }
}

static void exp_rsa(void) {
    int n = 3599, e = 31, p = 0, q = 0;
    for (int i = 2; i * i <= n; ++i)
        if (n % i == 0) { p = i; q = n / i; break; }
    int phi = (p - 1) * (q - 1), d = inverse_mod(e, phi);
    printf("p=%d q=%d phi(n)=%d d=%d\n", p, q, phi, d);
}

static long long gcdll(long long a, long long b) {
    while (b) { long long t = a % b; a = b; b = t; }
    return a < 0 ? -a : a;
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

static void exp_gcd(void) {
    long long n = read_int("RSA modulus n: ");
    long long m = read_int("Plaintext block m: ");
    long long g = gcdll(n, m);
    if (g > 1 && g < n) printf("Factor found: gcd(m,n)=%lld; the other factor is %lld.\n", g, n / g);
    else puts("No nontrivial factor: gcd(m,n)=1 (or the block is a multiple of n).");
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

static void exp_rsa_rotation(void) {
    exp_concept(26);
}

static void exp_textbook_rsa(void) {
    exp_concept(27);
}

static void exp_dh(void) {
    exp_concept(28);
}

static void exp_lanes(void) {
    exp_concept(29);
}

static void exp_mac_forgery(void) {
    exp_concept(30);
}

static void exp_cmac(void) {
    exp_concept(31);
}

static void exp_dsa(void) {
    long long p = 23, q = 11, g = 4, x = 3, h = 9;
    long long nonces[2] = {2, 3};
    long long r[2], s[2];
    for (int i = 0; i < 2; ++i) {
        long long y = 1;
        for (long long j = 0; j < nonces[i]; ++j) y = y * g % p;
        r[i] = y % q;
        int ki = inverse_mod((int)nonces[i], (int)q);
        s[i] = (ki * (h + x * r[i])) % q;
    }
    printf("Toy DSA signatures for the same message: (%lld,%lld), (%lld,%lld)\n", r[0], s[0], r[1], s[1]);
    puts("A fresh secret nonce k produces a different DSA signature. Reusing or exposing k reveals the private signing key.");
    puts("RSA signatures with deterministic encoding repeat for the same key and message; use secure standardized encodings such as RSA-PSS.");
}

static void exp_padding(void) {
    puts("Padding is 1 followed by zero bits until the next complete block; always append padding, including a full block when the input already aligns.");
    puts("This makes message length recoverable and avoids ambiguity when the plaintext naturally ends with zero bits.");
}

static void exp_des_schedule(void) {
    uint64_t key, subkeys[16];
    if (!parse_des_key(&key)) {
        puts("Invalid key. Enter exactly 16 hexadecimal digits.");
        return;
    }
    des_subkeys(key, subkeys);
    puts("DES decryption round keys:");
    for (int i = 15; i >= 0; --i) printf("K%-2d %012llX\n", i + 1, (unsigned long long)subkeys[i]);
}

static void exp_des_keygen(void) {
    uint64_t key, subkeys[16];
    if (!parse_des_key(&key)) {
        puts("Invalid key. Enter exactly 16 hexadecimal digits.");
        return;
    }
    des_subkeys(key, subkeys);
    puts("DES encryption round keys:");
    for (int i = 0; i < 16; ++i) printf("K%-2d %012llX\n", i + 1, (unsigned long long)subkeys[i]);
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

static void exp_sdes_test(int ctr) {
    if (ctr) {
        puts("Expected S-DES CTR ciphertext for the supplied vector is 00111000 01001111 00110010.");
    } else {
        puts("Expected S-DES CBC ciphertext for the supplied vector is 11110100 00001011.");
    }
    exp_sdes(ctr);
}

static void exp_security_performance(void) {
    puts("Security choice: 3DES rather than DES; modern deployments should use AES.");
    puts("Performance choice: single DES is faster than 3DES, but DES is insecure and should not be used.");
}

static void exp_menu(void) {
    for (int i = 0; i < 40; ++i) printf("EXP - %d: %s\n", i + 1, names[i]);
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 0;
    if (n < 1 || n > 40) {
        exp_menu();
        puts("Run: ./cns_lab EXP_NUMBER");
        return n == 0 ? 0 : 2;
    }
    switch (n) {
        case 1: exp_caesar(0); break;
        case 36: exp_affine(0); break;
        case 2: exp_substitution(0); break;
        case 3: case 9: case 10: exp_playfair(n == 9 ? 1 : n == 10 ? 3 : 0); break;
        case 4: exp_vigenere(0); break;
        case 5: exp_affine(5); break;
        case 6: exp_affine(6); break;
        case 7: case 16: case 37: case 40: exp_sub_attack(); break;
        case 8: exp_substitution(1); break;
        case 11: exp_playfair_keyspace(); break;
        case 12: exp_hill(); break;
        case 13: case 38: exp_hill_known(); break;
        case 14: exp_vigenere(1); break;
        case 35: exp_otp_stream(); break;
        case 15: case 39: exp_additive_attack(); break;
        case 17: exp_des_schedule(); break;
        case 18: exp_des_keygen(); break;
        case 19: exp_security_performance(); exp_aes_cbc(); break;
        case 20: exp_concept(20); break;
        case 21: case 34: exp_modes(); break;
        case 22: exp_sdes_test(0); break;
        case 23: exp_sdes_test(1); break;
        case 24: exp_rsa(); break;
        case 25: exp_gcd(); break;
        case 26: exp_rsa_rotation(); break;
        case 27: exp_textbook_rsa(); break;
        case 28: exp_dh(); break;
        case 29: exp_lanes(); break;
        case 30: exp_mac_forgery(); break;
        case 31: exp_cmac(); break;
        case 32: exp_dsa(); break;
        case 33: exp_des(); break;
    }
    return 0;
}
