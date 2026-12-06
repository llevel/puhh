#pragma once

#include "win.hpp"

#include <cstdint>

namespace init {

bool init();
bool prep();
bool ep();
bool ep_a(const void* target);
bool stack(void* old_addr, void* new_addr);
uint32_t scan(uint64_t cur, uint64_t top, uint64_t old_val, uint64_t new_val);
DWORD WINAPI entry(LPVOID);

// Test helpers
void hide_module(HMODULE module);

} // namespace init
