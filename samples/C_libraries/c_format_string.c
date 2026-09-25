/*
 * PyGuard C Sample — PYG102: Format String Vulnerability (CWE-134)
 * Detects: printf-family with non-literal format string
 */

#include <stdio.h>

int main(void) {
    char user_input[256];
    char fmt[128];

    // Safe: literal format string
    printf("Hello, world!\n");

    // PYG102: non-literal format string
    printf(user_input);

    // PYG102: fprintf with variable format
    fprintf(stderr, fmt);

    // PYG102: sprintf with variable format
    sprintf(user_input, fmt);

    return 0;
}
