# Cryptography and Network Security Lab

The 40 experiments are implemented as one C program. Each experiment has its own numbered handler and can be run independently by number.

## Build and run

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic cns_lab.c -o cns_lab -lcrypto -lm
./cns_lab
./cns_lab 1
```

Running without a number lists every experiment. Interactive programs prompt for their text, keys, or parameters. Experiment 12 uses the plaintext and key from the question. Experiments 22 and 23 accept byte groups in binary.

## Experiment index

| Number | Name |
|---:|---|
| 1 | Caesar Cipher |
| 2 | Monoalphabetic Substitution |
| 3 | Playfair Cipher |
| 4 | Polyalphabetic Vigenere Cipher |
| 5 | Affine Cipher |
| 6 | Affine Cipher Frequency Analysis |
| 7 | Simple Substitution Frequency Analysis |
| 8 | Keyword Substitution Cipher |
| 9 | Playfair Decryption |
| 10 | Playfair with Given Matrix |
| 11 | Playfair Keyspace |
| 12 | Hill Cipher |
| 13 | Hill Known-Plaintext Attack |
| 14 | One-Time-Pad Vigenere |
| 15 | Additive Cipher Frequency Attack |
| 16 | Monoalphabetic Cipher Frequency Attack |
| 17 | DES Decryption Key Schedule |
| 18 | DES Key Generation |
| 19 | AES CBC Encryption |
| 20 | ECB and CBC Error Propagation |
| 21 | ECB CBC CFB Padding |
| 22 | S-DES CBC |
| 23 | S-DES Counter Mode |
| 24 | RSA Private Key |
| 25 | RSA Common-Factor Test |
| 26 | RSA Key Rotation |
| 27 | Textbook RSA Character Attack |
| 28 | Diffie-Hellman |
| 29 | SHA-3 Capacity Lanes |
| 30 | CBC-MAC Forgery |
| 31 | CMAC Subkeys |
| 32 | DSA Randomized Signature |
| 33 | DES Encryption and Decryption |
| 34 | ECB CBC CFB Padding |
| 35 | One-Time-Pad Vigenere |
| 36 | Affine Cipher |
| 37 | Additive Cipher Frequency Attack |
| 38 | Hill Known-Plaintext Attack |
| 39 | Additive Cipher Frequency Attack |
| 40 | Monoalphabetic Cipher Frequency Attack |

## Notes

The DES and S-DES examples are for coursework only. DES is obsolete, and the zero key and IV used by the AES demonstrations are fixed test values, not production credentials. Frequency-only substitution cracking is approximate and returns candidate plaintexts rather than guaranteeing a solution.
