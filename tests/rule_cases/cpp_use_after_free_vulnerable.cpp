#include <cstdlib>
void f(char *p) {
    free(p);
    p[0] = 1;
}

void early(char *p, int e) {
    if (e) {
        free(p);
    }
    p[0] = 1;
}
