// Cksum.cpp
// cksum.py of the course in C++ (see Cksum.h)
#include "Cksum.h"

namespace cksum {

namespace {

const std::uint32_t BYTE_MASK  = 0xFFu;
const unsigned      BYTE_BITS  = 8;
const unsigned      TOP_SHIFT  = 24;   // to get the top byte of s

// one step of the CRC: s = (s << 8) ^ table[(s >> 24) ^ b]
[[nodiscard]] constexpr std::uint32_t step(std::uint32_t s, std::uint32_t byte) noexcept {
    const std::uint32_t index = ((s >> TOP_SHIFT) ^ byte) & BYTE_MASK;   // always 0-255
    return (s << BYTE_BITS) ^ CRC_TABLE[index];
}

}  // namespace

void Calculator::update(protocol::ByteView data) noexcept {
    for (const protocol::Byte b : data) {
        state_ = step(state_, b);
    }
    length_ += data.size();
}

std::uint32_t Calculator::value() const noexcept {
    // add the length, low byte first, until it is 0
    // (like "while n: c = n & 0o377; n >>= 8" in cksum.py)
    std::uint32_t s = state_;
    for (std::uint64_t n = length_; n != 0; n >>= BYTE_BITS) {
        s = step(s, static_cast<std::uint32_t>(n & BYTE_MASK));
    }
    return ~s;
}

std::uint32_t calculate(protocol::ByteView data) noexcept {
    Calculator calc;
    calc.update(data);
    return calc.value();
}

}  // namespace cksum
