/*
 * PyGuard C Sample — PYG105: Hardcoded Credentials (CWE-798)
 * Detects: variables with sensitive names initialized to literals
 */

#include <stdint.h>

// PYG105: hardcoded encryption key
static const uint8_t encryption_key[16] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
};

// PYG105: hardcoded password
static const char *password = "SuperSecret123!";

// PYG105: hardcoded API key
static const char *api_key = "AKIAIOSFODNN7EXAMPLE";

// PYG105: hardcoded IV
static const unsigned char iv[16] = "0123456789abcdef";

// PYG105: hardcoded token
static const char *auth_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

// Safe: not a sensitive name
static const char *app_name = "MyApplication";

int main(void) {
    return 0;
}
