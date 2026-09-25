/*
 * PyGuard C Sample — PYG104: Integer Overflow in Allocation (CWE-190)
 * Detects: malloc/calloc/realloc with multiplication in size argument
 */

#include <stdlib.h>
#include <stdint.h>

int main(void) {
    size_t n = 1024;

    // PYG104: calloc — a*b can overflow
    int *arr = calloc(n, sizeof(int));

    // PYG104: malloc with multiplication — overflow risk
    char *buf = malloc(n * sizeof(char) * 4);

    // PYG104: realloc with multiplication
    buf = realloc(buf, n * 2);

    // Safe: single argument, no multiplication
    char *safe = malloc(256);

    free(arr);
    free(buf);
    free(safe);
    return 0;
}
