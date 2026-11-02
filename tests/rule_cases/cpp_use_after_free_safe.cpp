#include <cstdlib>
void f(char *p, int e) {
    if (e) {
        free(p);
        return;
    }
    p[0] = 1;
}

void g(char *p) {
    delete p;
    p = nullptr;
}
