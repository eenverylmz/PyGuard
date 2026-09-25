/*
 * PyGuard C/C++ Sample — PYG113: Path Traversal (CWE-22)
 * Detects: fopen, open, ifstream with non-literal path arguments
 */

#include <stdio.h>
#include <fstream>
#include <string>

// PYG113: fopen with dynamic path (C)
void read_file_c(const char *user_path) {
    FILE *f = fopen(user_path, "r");
    if (f) fclose(f);
}

// PYG113: std::ifstream with dynamic path (C++)
void read_file_cpp(const std::string &user_path) {
    std::ifstream file(user_path);
    // ...
}

// PYG113: open() with dynamic path (C)
int open_file(const char *path) {
    int fd = open(path, O_RDONLY);
    return fd;
}

// Safe: literal path
void read_safe(void) {
    FILE *f = fopen("/etc/hosts", "r");
    if (f) fclose(f);
}

int main(void) {
    read_file_c("/tmp/test.txt");
    read_file_cpp("/tmp/test.txt");
    return 0;
}
