#pragma once

#include <cstdint>

namespace violation {

struct Snapshot {
    bool ctx_found = false;
    uint8_t require_bypass = 0;
    uint32_t state_mode = 0;
    uint32_t lua_flags[2]{};
    uint32_t ping_mask = 0;
    uint32_t fixes_applied = 0;
};

void spawn();
void snapshot(Snapshot& out);

// Exposed for unit tests
bool from_heartbeat_job(uintptr_t base, uintptr_t& ctx_out);
bool from_arbiter(uintptr_t base, uintptr_t& ctx_out);

} // namespace violation
