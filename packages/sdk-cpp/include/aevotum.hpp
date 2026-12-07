#pragma once
#include <aevotum.h>
#include <array>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aevotum {
using Commitment = std::array<uint8_t, AEVOTUM_DIGEST_BYTES>;

class Error : public std::runtime_error {
public:
    const int32_t code;
    explicit Error(int32_t value)
        : std::runtime_error("Aevotum SDK error " + std::to_string(value)), code(value) {}
};

inline const uint8_t* descriptor_data(std::string_view text) {
    if (text.size() > AEVOTUM_DESCRIPTOR_MAX) throw Error(AEVOTUM_INVALID_CHECKPOINT);
    return reinterpret_cast<const uint8_t*>(text.data());
}

inline Commitment checkpoint_commitment(std::string_view checkpoint) {
    Commitment out{};
    auto result = aevotum_checkpoint_commitment_v1(descriptor_data(checkpoint),
        static_cast<uint32_t>(checkpoint.size()), out.data(), out.size());
    if (result < 0) throw Error(result);
    return out;
}

inline std::string verify_anchored_evidence(const std::vector<uint8_t>& bundle,
                                            std::string_view checkpoint, const Commitment& pin) {
    std::array<uint8_t, AEVOTUM_REPORT_CAPACITY> out{};
    auto len = bundle.size() > AEVOTUM_EVIDENCE_MAX ? AEVOTUM_EVIDENCE_MAX + 1
                                                    : static_cast<uint32_t>(bundle.size());
    auto result = aevotum_verify_anchored_v1(bundle.data(), len, descriptor_data(checkpoint),
        static_cast<uint32_t>(checkpoint.size()), pin.data(), pin.size(), out.data(), out.size());
    if (result < 0) throw Error(result);
    return std::string(reinterpret_cast<const char*>(out.data()), static_cast<size_t>(result));
}
} // namespace aevotum
