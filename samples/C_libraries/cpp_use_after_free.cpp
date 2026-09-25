/*
 * PyGuard C/C++ Sample — PYG111: Use-After-Free (CWE-416)
 * Detects: pointer used after free() or delete
 */

#include <stdlib.h>

int main(void) {
    int *arr = (int *)malloc(10 * sizeof(int));

    // Use the allocation
    arr[0] = 42;

    // Free the allocation
    free(arr);

    // PYG111: use-after-free — dereferencing freed pointer
    arr[0] = 99;

    // PYG111: use-after-free — pointer dereference
    *arr = 100;

    // C++ version
    int *obj = new int(42);
    delete obj;

    // PYG111: use-after-free after delete
    *obj = 99;

    // PYG111: array use-after-free
    int *buf = new int[50];
    delete[] buf;

    // PYG111: access after delete[]
    buf[0] = 1;

    return 0;
}
