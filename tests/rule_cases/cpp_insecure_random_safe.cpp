#include <random>
int roll() {
    std::random_device device;
    return device();
}
