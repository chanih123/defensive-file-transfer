// Cksum.h
// CRC like the linux cksum command. This is cksum.py from the course
// (unit 7) written in C++. The client calculates the CRC of the file and
// compares it to the CRC the server sends in 1603, and then sends 900/901/902.
//
// The algorithm (same as cksum.py):
//   s = 0
//   for every byte b of the data:   s = (s << 8) ^ table[(s >> 24) ^ b]
//   for every byte c of the length (low byte first, until it is 0):
//                                   s = (s << 8) ^ table[(s >> 24) ^ c]
//   result = ~s                      (all on 32 bit unsigned)
//
// The table is built at compile time from the polynomial 0x04C11DB7, and
// static_assert checks it against the table of the lecturer.
// The index to the table is always 0-255 and the length is 64 bit.
#pragma once

#include "Protocol.h"

#include <array>
#include <cstdint>

namespace cksum {

const std::uint32_t POLYNOMIAL = 0x04C11DB7u;
const std::size_t   TABLE_SIZE = 256;

// build the CRC table
[[nodiscard]] constexpr std::array<std::uint32_t, TABLE_SIZE> make_table() noexcept {
    std::array<std::uint32_t, TABLE_SIZE> table{};
    for (std::uint32_t i = 0; i < TABLE_SIZE; ++i) {
        std::uint32_t crc = i << 24;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x80000000u) ? ((crc << 1) ^ POLYNOMIAL) : (crc << 1);
        }
        table[i] = crc;
    }
    return table;
}

// constexpr and not const, so the table is built when we compile and static_assert can check it
inline constexpr std::array<std::uint32_t, TABLE_SIZE> CRC_TABLE = make_table();

// check some values from crctab of the lecturer
static_assert(CRC_TABLE[0]   == 0x00000000u);
static_assert(CRC_TABLE[1]   == 0x04c11db7u);
static_assert(CRC_TABLE[128] == 0x690ce0eeu);
static_assert(CRC_TABLE[255] == 0xb1f740b4u);

// calculates the CRC in parts: call update() for every part and then value().
// so we don't need all the file in memory
class Calculator {
public:
    void update(protocol::ByteView data) noexcept;
    [[nodiscard]] std::uint32_t value() const noexcept;   // doesn't change the state

private:
    std::uint32_t state_  = 0;
    std::uint64_t length_ = 0;   // how many bytes we got until now
};

// CRC of all the data at once, same as calculate_cksum() in cksum.py
[[nodiscard]] std::uint32_t calculate(protocol::ByteView data) noexcept;

}  // namespace cksum
