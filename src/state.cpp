#include "state.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace state {

namespace {

std::atomic<void*> g_self{nullptr};
std::atomic<uint8_t*> g_base{nullptr};
std::atomic<uint32_t> g_seed{0};
std::atomic<uintptr_t> g_mod_base{0};
std::atomic<size_t> g_mod_size{0};
std::atomic<uintptr_t> g_id_tramp_base{0};
std::atomic<size_t> g_id_tramp_size{0};
std::atomic<void*> g_firmware{nullptr};
std::atomic<void*> g_adapters{nullptr};
std::atomic<int64_t> g_t0{0};
std::atomic<int64_t> g_t1{0};
std::atomic<void*> g_hash{nullptr};
std::atomic<uint32_t> g_hash_obj{0};
std::atomic<void*> g_veh{nullptr};
std::atomic<uint32_t> g_fail_code{0};
std::atomic<size_t> g_dir_len{0};
wchar_t g_dir[260]{};

constexpr size_t MAX_HIDDEN_REGIONS = 8;
struct HiddenRegion {
    std::atomic<uintptr_t> base{0};
    std::atomic<size_t> size{0};
};
HiddenRegion g_hidden_regions[MAX_HIDDEN_REGIONS]{};

} // namespace

void set_self(void* module) {
    g_self.store(module, std::memory_order_release);
}
void* this_module() {
    return g_self.load(std::memory_order_acquire);
}

void set_base(uint8_t* base) {
    g_base.store(base, std::memory_order_release);
}
uint8_t* base() {
    return g_base.load(std::memory_order_acquire);
}

void set_seed(uint32_t value) {
    g_seed.store(value, std::memory_order_release);
}
uint32_t seed() {
    return g_seed.load(std::memory_order_acquire);
}

void set_hidden_module(uintptr_t base, size_t size) {
    g_mod_base.store(base, std::memory_order_release);
    g_mod_size.store(size, std::memory_order_release);
    add_hidden_region(base, size);
}
void hidden_module(uintptr_t& base, size_t& size) {
    base = g_mod_base.load(std::memory_order_acquire);
    size = g_mod_size.load(std::memory_order_acquire);
}

void add_hidden_region(uintptr_t base, size_t size) {
    if (base == 0 || size == 0) return;
    for (auto& r : g_hidden_regions) {
        uintptr_t cur = r.base.load(std::memory_order_acquire);
        if (cur == base) {
            r.size.store(size, std::memory_order_release);
            return;
        }
        if (cur == 0) {
            uintptr_t expected = 0;
            if (r.base.compare_exchange_strong(expected, base, std::memory_order_acq_rel, std::memory_order_acquire)) {
                r.size.store(size, std::memory_order_release);
                return;
            }
            if (expected == base) {
                r.size.store(size, std::memory_order_release);
                return;
            }
        }
    }
}

bool is_hidden_addr(uintptr_t addr) {
    if (addr == 0) return false;
    for (const auto& r : g_hidden_regions) {
        uintptr_t base = r.base.load(std::memory_order_acquire);
        size_t size = r.size.load(std::memory_order_acquire);
        if (base != 0 && size != 0 && addr >= base && (addr - base) < size) {
            return true;
        }
    }
    return false;
}

bool is_hidden_base(uintptr_t base) {
    if (base == 0) return false;
    for (const auto& r : g_hidden_regions) {
        if (r.base.load(std::memory_order_acquire) == base) {
            return true;
        }
    }
    return false;
}

void clear_hidden_regions() {
    for (auto& r : g_hidden_regions) {
        r.size.store(0, std::memory_order_release);
        r.base.store(0, std::memory_order_release);
    }
}

void set_id_tramp(uintptr_t base, size_t size) {
    g_id_tramp_base.store(base, std::memory_order_release);
    g_id_tramp_size.store(size, std::memory_order_release);
    add_hidden_region(base, size);
}
void id_tramp(uintptr_t& base, size_t& size) {
    base = g_id_tramp_base.load(std::memory_order_acquire);
    size = g_id_tramp_size.load(std::memory_order_acquire);
}

void set_firmware(void* func) {
    g_firmware.store(func, std::memory_order_release);
}
void* firmware() {
    return g_firmware.load(std::memory_order_acquire);
}

void set_adapters(void* func) {
    g_adapters.store(func, std::memory_order_release);
}
void* adapters() {
    return g_adapters.load(std::memory_order_acquire);
}

void set_t0(int64_t value) {
    g_t0.store(value, std::memory_order_release);
}
int64_t t0() {
    return g_t0.load(std::memory_order_acquire);
}

void set_t1(int64_t value) {
    g_t1.store(value, std::memory_order_release);
}
int64_t t1() {
    return g_t1.load(std::memory_order_acquire);
}

void set_hash(void* handle, uint32_t object_len) {
    g_hash.store(handle, std::memory_order_release);
    g_hash_obj.store(object_len, std::memory_order_release);
}
void* hash() {
    return g_hash.load(std::memory_order_acquire);
}
uint32_t hash_obj() {
    return g_hash_obj.load(std::memory_order_acquire);
}

void set_veh(void* handle) {
    g_veh.store(handle, std::memory_order_release);
}
void* veh() {
    return g_veh.load(std::memory_order_acquire);
}

void set_fail(uint32_t code) {
    uint32_t expected = 0;
    g_fail_code.compare_exchange_strong(expected, code, std::memory_order_acq_rel, std::memory_order_acquire);
}
uint32_t fail() {
    return g_fail_code.load(std::memory_order_acquire);
}

void set_dir(const wchar_t* dir, size_t len) {
    size_t n = std::min<size_t>(len, 259);
    if (n > 0 && dir) {
        std::memcpy(g_dir, dir, n * sizeof(wchar_t));
    }
    g_dir[n] = L'\0';
    g_dir_len.store(n, std::memory_order_release);
}

const wchar_t* dir(size_t& len) {
    len = g_dir_len.load(std::memory_order_acquire);
    return g_dir;
}

} // namespace state
