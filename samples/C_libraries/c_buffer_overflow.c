/*
 * PyGuard C Sample — PYG100: Buffer Overflow (CWE-120)
 * Detects: strcpy, strcat, gets, sprintf, scanf, etc.
 */

#include <stdio.h>
#include <string.h>

int main(void) {
    char buffer[64];
    char src[128];

    // PYG100: strcpy — no bounds check
    strcpy(buffer, src);

    // PYG100: strcat — no bounds check
    strcat(buffer, src);

    // PYG100: gets — inherently unsafe
    gets(buffer);

    // PYG100: sprintf — can overflow
    sprintf(buffer, "%s", src);

    // PYG100: scanf with unbounded %s
    scanf("%s", buffer);

    return 0;
}
