// 测量 readHeader 的耗时，确认伪造的 KDF 轮数不再放大读头开销。
#include "decfile.h"
#include <chrono>
#include <cstdio>
using namespace dec;
int main(int argc, char** argv) {
    auto t0 = std::chrono::steady_clock::now();
    HeaderInfo h;
    DecError e = readHeader(argv[1], "", h);
    auto t1 = std::chrono::steady_clock::now();
    printf("%-14s 耗时 %6.3f 秒  err=%d  iterations=%u\n",
           argv[1], std::chrono::duration<double>(t1 - t0).count(), (int)e, h.iterations);
    return 0;
}
