/*
 * PyGuard C/C++ Sample — PYG112: Insecure Random (CWE-330)
 * Detects: rand(), srand(), random(), srandom()
 */

#include <cstdlib>
#include <random>
#include <iostream>

int main(void) {
    // PYG112: srand() — seeds insecure PRNG
    srand(12345);

    // PYG112: rand() — not cryptographically secure
    int r1 = rand();
    int r2 = rand() % 100;

    // PYG112: random() — not cryptographically secure
    long r3 = random();

    // PYG112: srandom() — seeds insecure PRNG
    srandom(54321);

    // Safe: C++11 <random> with proper engine
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(1, 100);
    int safe = dis(gen);

    return 0;
}
