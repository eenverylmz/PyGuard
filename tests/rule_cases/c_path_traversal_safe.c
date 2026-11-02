#include <stdio.h>
void load(void) {
    FILE *f = fopen("/etc/app.conf", "r");
    fclose(f);
}
