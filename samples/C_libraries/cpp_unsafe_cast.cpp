/*
 * PyGuard C++ Sample — PYG110: Unsafe Type Cast (CWE-704, CWE-843)
 * Detects: C-style casts, reinterpret_cast<>
 */

#include <cstdint>

int main(void) {
    int x = 42;
    void *ptr = &x;

    // PYG110: C-style cast — combines static_cast, const_cast, reinterpret_cast
    char *c = (char *)ptr;

    // PYG110: C-style cast with pointer type
    double *d = (double *)&x;

    // PYG110: reinterpret_cast — reinterprets bit pattern without type check
    int *p = reinterpret_cast<int *>(ptr);

    // PYG110: reinterpret_cast to unrelated type
    float *f = reinterpret_cast<float *>(&x);

    // Safe: static_cast for well-defined conversions
    double safe = static_cast<double>(x);

    return 0;
}
