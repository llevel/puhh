#pragma once

#include <cstdint>

namespace hwid {

bool seed();
bool selftest(uint8_t* base);
uintptr_t wrap_import(const char* symbol, uintptr_t real);

// Exposed for unit tests
uint32_t derive_seed(const uint8_t* tag, size_t tag_len, const uint8_t* material, size_t mat_len);

} // namespace hwid
