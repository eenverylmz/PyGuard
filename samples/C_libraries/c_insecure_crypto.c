/*
 * PyGuard C Sample — PYG103: Insecure Crypto (CWE-327)
 * Detects: rand(), srand(), MD5, SHA-1, DES usage
 */

#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/des.h>

int main(void) {
    unsigned char buf[32];

    // PYG103: rand() — not cryptographically secure
    int r = rand();

    // PYG103: srand() — seeds insecure PRNG
    srand(12345);

    // PYG103: MD5 — cryptographically broken
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);

    // PYG103: SHA-1 — deprecated for security
    EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);

    // PYG103: DES — 56-bit key, insecure
    DES_set_key(NULL, NULL);

    EVP_MD_CTX_free(ctx);
    return 0;
}
