#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static void exp_playfair_keyspace(void) {
    puts("Raw square permutations: 25! = 15,511,210,043,330,985,984,000,000.");
    puts("log2(25!) = 83.68 bits, approximately 2^84.");
    puts("Global cyclic rotations of the five rows and five columns preserve the cipher, giving 25 equivalent arrangements.");
    long double raw = 1;
    for (int i = 1; i <= 25; ++i) raw *= i;
    long double effective = raw / 25;
    printf("Effective key count: %.0Lf (approximately 2^%.2Lf).\n", effective, log2l(effective));
}

int main(void) {
    exp_playfair_keyspace();
    return 0;
}
