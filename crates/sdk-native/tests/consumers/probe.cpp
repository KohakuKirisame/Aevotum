#include <aevotum.hpp>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>

static std::vector<uint8_t> read(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}
int main(int, char** args) {
    try {
        const auto commitment = aevotum::checkpoint_commitment(args[3]);
        std::ofstream(args[5], std::ios::binary).write(reinterpret_cast<const char*>(commitment.data()), commitment.size());
        const auto bytes = read(args[4]);
        aevotum::Commitment pin{};
        if (bytes.size() != pin.size()) throw aevotum::Error(AEVOTUM_ANCHOR_MISMATCH);
        std::copy(bytes.begin(), bytes.end(), pin.begin());
        std::cout << aevotum::verify_anchored_evidence(read(args[2]), args[3], pin);
    } catch (const aevotum::Error& e) { std::cout << e.code; }
}
