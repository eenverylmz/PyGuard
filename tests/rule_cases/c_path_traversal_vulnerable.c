#include <stdio.h>
extern char *get_path(void);
void load(void) {
    FILE *f = fopen(get_path(), "r");
    fclose(f);
}
