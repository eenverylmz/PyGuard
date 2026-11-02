#include <string.h>
void copy(char *input) {
    char buf[64];
    strncpy(buf, input, sizeof(buf) - 1);
}
