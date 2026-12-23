# Cryptography and Network Security Lab

Each experiment is in its own standalone C source file named `exp_NN_experiment_name.c`. Each file contains that experiment's `main` and the helper code it needs.

## Build and run an experiment

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic exp_01_caesar_cipher.c -o exp1
./exp1
```

Replace the source filename with the experiment you want to run; each program is compiled and executed separately. Interactive programs prompt for their text, keys, or parameters. Experiment 12 uses the plaintext and key from the question. Experiments 22 and 23 accept byte groups in binary.

Experiments 19, 21, 33, and 34 use OpenSSL and require its development headers and crypto library (`-lcrypto`). The other experiments have no OpenSSL dependency and can be copied into online C compilers such as GDB Online.

## Experiment index

| Number | Name | Source file |
|---:|---|---|
| 1 | Caesar Cipher | `exp_01_caesar_cipher.c` |
| 2 | Monoalphabetic Substitution | `exp_02_monoalphabetic_substitution.c` |
| 3 | Playfair Cipher | `exp_03_playfair_cipher.c` |
| 4 | Polyalphabetic Vigenere Cipher | `exp_04_polyalphabetic_vigenere_cipher.c` |
| 5 | Affine Cipher | `exp_05_affine_cipher.c` |
| 6 | Affine Cipher Frequency Analysis | `exp_06_affine_cipher_frequency_analysis.c` |
| 7 | Simple Substitution Frequency Analysis | `exp_07_simple_substitution_frequency_analysis.c` |
| 8 | Keyword Substitution Cipher | `exp_08_keyword_substitution_cipher.c` |
| 9 | Playfair Decryption | `exp_09_playfair_decryption.c` |
| 10 | Playfair with Given Matrix | `exp_10_playfair_with_given_matrix.c` |
| 11 | Playfair Keyspace | `exp_11_playfair_keyspace.c` |
| 12 | Hill Cipher | `exp_12_hill_cipher.c` |
| 13 | Hill Known-Plaintext Attack | `exp_13_hill_known_plaintext_attack.c` |
| 14 | One-Time-Pad Vigenere | `exp_14_one_time_pad_vigenere.c` |
| 15 | Additive Cipher Frequency Attack | `exp_15_additive_cipher_frequency_attack.c` |
| 16 | Monoalphabetic Cipher Frequency Attack | `exp_16_monoalphabetic_cipher_frequency_attack.c` |
| 17 | DES Decryption Key Schedule | `exp_17_des_decryption_key_schedule.c` |
| 18 | DES Key Generation | `exp_18_des_key_generation.c` |
| 19 | AES CBC Encryption | `exp_19_aes_cbc_encryption.c` |
| 20 | ECB and CBC Error Propagation | `exp_20_ecb_and_cbc_error_propagation.c` |
| 21 | ECB CBC CFB Padding | `exp_21_ecb_cbc_cfb_padding.c` |
| 22 | S-DES CBC | `exp_22_s_des_cbc.c` |
| 23 | S-DES Counter Mode | `exp_23_s_des_counter_mode.c` |
| 24 | RSA Private Key | `exp_24_rsa_private_key.c` |
| 25 | RSA Common-Factor Test | `exp_25_rsa_common_factor_test.c` |
| 26 | RSA Key Rotation | `exp_26_rsa_key_rotation.c` |
| 27 | Textbook RSA Character Attack | `exp_27_textbook_rsa_character_attack.c` |
| 28 | Diffie-Hellman | `exp_28_diffie_hellman.c` |
| 29 | SHA-3 Capacity Lanes | `exp_29_sha_3_capacity_lanes.c` |
| 30 | CBC-MAC Forgery | `exp_30_cbc_mac_forgery.c` |
| 31 | CMAC Subkeys | `exp_31_cmac_subkeys.c` |
| 32 | DSA Randomized Signature | `exp_32_dsa_randomized_signature.c` |
| 33 | DES Encryption and Decryption | `exp_33_des_encryption_and_decryption.c` |
| 34 | ECB CBC CFB Padding | `exp_34_ecb_cbc_cfb_padding.c` |
| 35 | One-Time-Pad Vigenere | `exp_35_one_time_pad_vigenere.c` |
| 36 | Affine Cipher | `exp_36_affine_cipher.c` |
| 37 | Additive Cipher Frequency Attack | `exp_37_additive_cipher_frequency_attack.c` |
| 38 | Hill Known-Plaintext Attack | `exp_38_hill_known_plaintext_attack.c` |
| 39 | Additive Cipher Frequency Attack | `exp_39_additive_cipher_frequency_attack.c` |
| 40 | Monoalphabetic Cipher Frequency Attack | `exp_40_monoalphabetic_cipher_frequency_attack.c` |

## Notes

The DES and S-DES examples are for coursework only. DES is obsolete, and the zero key and IV used by the AES demonstrations are fixed test values, not production credentials. Frequency-only substitution cracking is approximate and returns candidate plaintexts rather than guaranteeing a solution.
