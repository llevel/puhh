#include "hwid.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "profile.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>

namespace hwid {

namespace {

using RegQExAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegQExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegGetWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using FirmwareFn = UINT(WINAPI*)(DWORD, DWORD, PVOID, DWORD);
using AdaptersFn = ULONG(WINAPI*)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
using VolInfoFn = BOOL(WINAPI*)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
using DeviceIoFn = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
using CompNameFn = BOOL(WINAPI*)(LPWSTR, LPDWORD);
using SetupIdFn = BOOL(WINAPI*)(PVOID, PVOID, PWSTR, DWORD, PDWORD);

std::atomic<void*> g_reg_qexa{nullptr};
std::atomic<void*> g_reg_qexw{nullptr};
std::atomic<void*> g_reg_getw{nullptr};
std::atomic<void*> g_vol_info{nullptr};
std::atomic<void*> g_device_io{nullptr};
std::atomic<void*> g_comp_name{nullptr};
std::atomic<void*> g_setup_id{nullptr};

constexpr uint32_t SALT_GUID = 0x4D475549u;
constexpr uint32_t SALT_VOLUME = 0x564F4C31u;
constexpr uint32_t SALT_NAME = 0x434F4D50u;
constexpr uint32_t SALT_DISK = 0x4449534Bu;
constexpr uint32_t SALT_SETUP = 0x53455455u;
constexpr DWORD IOCTL_STORAGE_QUERY_PROPERTY_VAL = 0x002D1400u;

constexpr uint64_t SRC_FIRMWARE = 1;
constexpr uint64_t SRC_ADAPTERS = 2;
constexpr uint64_t SRC_VOLUME = 4;
constexpr uint64_t SRC_DEVICE = 5;
constexpr uint64_t SRC_NAME = 6;
constexpr uint64_t SRC_SETUP = 7;

constexpr char ALNUM[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr char HEX_LOWER[] = "0123456789abcdef";
constexpr char HEX_UPPER[] = "0123456789ABCDEF";

uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c;
}

bool eq_ignore_case(const char* a, size_t alen, const char* b, size_t blen) {
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        if (ascii_lower(static_cast<uint8_t>(a[i])) != ascii_lower(static_cast<uint8_t>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool wstr_eq_ignore_case(const wchar_t* w, const char* want) {
    size_t n = wcslen(w);
    size_t wn = std::strlen(want);
    if (n != wn) return false;
    for (size_t i = 0; i < n; ++i) {
        if (w[i] > 0x7F || ascii_lower(static_cast<uint8_t>(w[i])) != ascii_lower(static_cast<uint8_t>(want[i]))) {
            return false;
        }
    }
    return true;
}

bool is_guid_key_a(const char* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    size_t n = 0;
    while (name[n] != '\0') {
        if (++n > 32) return false;
    }
    return eq_ignore_case(name, n, "MachineGuid", 11) || eq_ignore_case(name, n, "HwProfileGuid", 13);
}

bool is_guid_key_w(const wchar_t* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    return wstr_eq_ignore_case(name, "MachineGuid") || wstr_eq_ignore_case(name, "HwProfileGuid");
}

void spoof_guid_str_a(uint8_t* buf, uint32_t cap, uint32_t salt) {
    if (!buf || cap < 37) return;
    bool braced = (buf[0] == '{');
    uint32_t need = braced ? 39 : 37;
    if (cap < need) return;

    uint32_t s = state::seed() ^ salt;
    uint8_t b[16]{};
    for (size_t i = 0; i < 16; ++i) {
        if ((i & 3) == 0) util::xors(s);
        b[i] = static_cast<uint8_t>(s >> ((i & 3) * 8));
    }
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);

    uint8_t tmp[40]{};
    size_t n = 0;
    if (braced) tmp[n++] = '{';
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) tmp[n++] = '-';
        tmp[n++] = static_cast<uint8_t>(HEX_LOWER[b[i] >> 4]);
        tmp[n++] = static_cast<uint8_t>(HEX_LOWER[b[i] & 0x0F]);
    }
    if (braced) tmp[n++] = '}';
    tmp[n] = '\0';

    size_t copy = std::min<size_t>(n, cap - 1);
    std::memcpy(buf, tmp, copy);
    buf[copy] = '\0';
}

void spoof_guid_str_w(wchar_t* buf, uint32_t bytes, uint32_t salt) {
    if (!buf || bytes < 37 * 2) return;
    uint8_t tmp[48]{};
    if (buf[0] == L'{') tmp[0] = '{';
    spoof_guid_str_a(tmp, sizeof(tmp), salt);
    size_t n = 0;
    while (n < sizeof(tmp) && tmp[n] != '\0')
        ++n;
    if ((n + 1) * 2 > bytes) return;
    for (size_t i = 0; i <= n; ++i) {
        buf[i] = static_cast<wchar_t>(tmp[i]);
    }
}

void smbios(uint8_t* buf, size_t len) {
    if (!buf || len < 8) return;
    uint32_t table_len = 0;
    std::memcpy(&table_len, buf + 4, 4);
    uint8_t* p = buf + 8;
    uint8_t* end = p + std::min<size_t>(table_len, len - 8);

    while (p + 4 <= end) {
        size_t elen = p[1];
        if (elen < 4 || p + elen > end) break;
        if (p[0] == 1 && elen >= 24) {
            uint32_t s = state::seed() ^ 0xA511E9B3u;
            for (size_t i = 0; i < 16; ++i) {
                if ((i & 3) == 0) util::xors(s);
                p[8 + i] = static_cast<uint8_t>(s >> ((i & 3) * 8));
            }
            p[14] = static_cast<uint8_t>((p[14] & 0x0F) | 0x40);
            p[16] = static_cast<uint8_t>((p[16] & 0x3F) | 0x80);
        }
        uint8_t* scan = p + elen;
        while (scan + 1 < end && (scan[0] != 0 || scan[1] != 0)) {
            ++scan;
        }
        if (scan + 1 >= end) break;
        p = scan + 2;
    }
}

bool read_machine_guid(uint8_t* out, size_t& out_len) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD size = 0;
    DWORD kind = 0;
    if (RegQueryValueExW(key, L"MachineGuid", nullptr, &kind, nullptr, &size) != ERROR_SUCCESS || size == 0 ||
        size > 512) {
        RegCloseKey(key);
        return false;
    }
    DWORD got = size;
    LSTATUS st = RegQueryValueExW(key, L"MachineGuid", nullptr, &kind, out, &got);
    RegCloseKey(key);
    if (st != ERROR_SUCCESS || got == 0) return false;
    while (got >= 2 && out[got - 1] == 0 && out[got - 2] == 0) {
        got -= 2;
    }
    if (got == 0) return false;
    out_len = got;
    return true;
}

bool stable_seed(uint32_t& out) {
    uint8_t guid[514]{};
    size_t guid_len = 0;
    if (!read_machine_guid(guid, guid_len)) return false;
    static constexpr uint8_t tag[] = "emu-4080-hwid-v1";
    out = derive_seed(tag, sizeof(tag) - 1, guid, guid_len);
    return true;
}

bool rotating_seed(uint32_t& out) {
    uint32_t random = 0;
    NTSTATUS st = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&random), 4, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    uint64_t tick = GetTickCount64();
    uint64_t pid = GetCurrentProcessId();
    uint64_t mix = tick ^ (pid << 32);

    static constexpr uint8_t tag1[] = "emu-4080-hwid-rotate-v1";
    static constexpr uint8_t tag2[] = "emu-4080-hwid-clock-v1";
    uint32_t clock = derive_seed(tag1, sizeof(tag1) - 1, reinterpret_cast<const uint8_t*>(&random), 4) ^
                     derive_seed(tag2, sizeof(tag2) - 1, reinterpret_cast<const uint8_t*>(&mix), 8);
    if (st < 0 || clock == 0) return false;
    out = clock;
    return true;
}

void fill_alnum(uint8_t* out, size_t len, uint32_t seed_val, uint32_t salt) {
    uint32_t s = seed_val ^ salt;
    for (size_t i = 0; i < len; ++i) {
        if ((i & 3) == 0) util::xors(s);
        uint8_t byte = static_cast<uint8_t>(s >> ((i & 3) * 8));
        out[i] = static_cast<uint8_t>(ALNUM[byte % 36]);
    }
}

uint32_t hash_wide(const wchar_t* text) {
    uint32_t h = 0x811C9DC5u;
    if (!text) return h;
    for (size_t i = 0; i < 260 && text[i] != L'\0'; ++i) {
        h ^= static_cast<uint32_t>(text[i]);
        h *= 0x01000193u;
    }
    return h;
}

UINT WINAPI hook_firmware(DWORD provider, DWORD id, PVOID buf, DWORD len) {
    void* real = state::firmware();
    if (!real) return 0;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_FIRMWARE, provider, id, 0);
    UINT got = reinterpret_cast<FirmwareFn>(real)(provider, id, buf, len);
    if (config::rand_hwid() && provider == 0x52534D42u && buf && got != 0 && got <= len) {
        smbios(static_cast<uint8_t*>(buf), got);
    }
    return got;
}

ULONG WINAPI hook_adapters(ULONG family, ULONG flags, PVOID reserved, PIP_ADAPTER_ADDRESSES buf, PULONG size) {
    ULONG cap = size ? *size : 0;
    void* real = state::adapters();
    ULONG st = real ? reinterpret_cast<AdaptersFn>(real)(family, flags, reserved, buf, size)
                    : static_cast<ULONG>(ERROR_INVALID_FUNCTION);
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_ADAPTERS, family, flags, 0);
    if (!config::rand_hwid() || st != 0 || !buf || !size || cap == 0) return st;

    uintptr_t lo = reinterpret_cast<uintptr_t>(buf);
    uintptr_t hi = lo + cap;
    if (hi < lo) return st;

    PIP_ADAPTER_ADDRESSES cur = buf;
    for (size_t i = 0; i < 256 && cur; ++i) {
        uintptr_t at = reinterpret_cast<uintptr_t>(cur);
        if (at < lo || at > hi || hi - at < sizeof(IP_ADAPTER_ADDRESSES)) break;
        uint32_t n = std::min<uint32_t>(cur->PhysicalAddressLength, MAX_ADAPTER_ADDRESS_LENGTH);
        uint32_t s =
            state::seed() ^ cur->IfIndex ^ (cur->Ipv6IfIndex << 16) ^ (0x9E3779B9u * static_cast<uint32_t>(i + 1));
        for (size_t j = 0; j < n; ++j) {
            if ((j & 3) == 0) util::xors(s);
            cur->PhysicalAddress[j] = static_cast<uint8_t>(s >> ((j & 3) * 8));
        }
        if (n != 0) {
            cur->PhysicalAddress[0] = static_cast<uint8_t>((cur->PhysicalAddress[0] | 2u) & 0xFEu);
        }
        cur = cur->Next;
    }
    return st;
}

BOOL WINAPI hook_vol_info(LPCWSTR root, LPWSTR vol_name, DWORD vol_len, LPDWORD serial, LPDWORD max_len, LPDWORD flags,
                          LPWSTR fs_name, DWORD fs_len) {
    void* real = g_vol_info.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<VolInfoFn>(real)(root, vol_name, vol_len, serial, max_len, flags, fs_name, fs_len);
    if (config::rand_hwid() && ok && serial) {
        uint32_t s = state::seed() ^ hash_wide(root) ^ SALT_VOLUME;
        util::xors(s);
        *serial = s;
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_VOLUME, static_cast<uint64_t>(ok), serial ? *serial : 0, 0);
    return ok;
}

BOOL WINAPI hook_device_io(HANDLE device, DWORD code, LPVOID input, DWORD input_len, LPVOID output, DWORD output_len,
                           LPDWORD returned, LPOVERLAPPED overlapped) {
    void* real = g_device_io.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok =
        reinterpret_cast<DeviceIoFn>(real)(device, code, input, input_len, output, output_len, returned, overlapped);
    if (code != IOCTL_STORAGE_QUERY_PROPERTY_VAL) return ok;
    DWORD bytes = returned ? std::min(*returned, output_len) : output_len;
    if (config::rand_hwid() && ok && output && bytes >= 28) {
        auto* base = static_cast<uint8_t*>(output);
        uint32_t offset = 0;
        std::memcpy(&offset, base + 24, 4);
        if (offset != 0 && offset < bytes) {
            size_t limit = std::min<size_t>(bytes - offset, 64);
            size_t len = 0;
            while (len < limit && base[offset + len] != 0)
                ++len;
            if (len != 0 && len < limit) {
                fill_alnum(base + offset, len, state::seed(), SALT_DISK ^ offset);
            }
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_DEVICE, code, static_cast<uint64_t>(ok), bytes);
    return ok;
}

BOOL WINAPI hook_comp_name(LPWSTR buf, LPDWORD size) {
    void* real = g_comp_name.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<CompNameFn>(real)(buf, size);
    if (config::rand_hwid() && ok && buf && size) {
        size_t len = std::min<size_t>(*size, 31);
        if (len != 0) {
            uint8_t bytes[31]{};
            fill_alnum(bytes, len, state::seed(), SALT_NAME);
            static constexpr char prefix[] = "DESKTOP-";
            for (size_t i = 0; i < std::min<size_t>(len, 8); ++i) {
                bytes[i] = static_cast<uint8_t>(prefix[i]);
            }
            for (size_t i = 0; i < len; ++i) {
                buf[i] = static_cast<wchar_t>(bytes[i]);
            }
            buf[len] = L'\0';
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_NAME, static_cast<uint64_t>(ok), size ? *size : 0, 0);
    return ok;
}

BOOL WINAPI hook_setup_instance_id(PVOID dev_info, PVOID dev_data, PWSTR id, DWORD buf_len, PDWORD required) {
    void* real = g_setup_id.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<SetupIdFn>(real)(dev_info, dev_data, id, buf_len, required);
    if (config::rand_hwid() && ok && id && buf_len != 0) {
        size_t cap = std::min<size_t>(buf_len, 1024);
        size_t len = 0;
        while (len < cap && id[len] != L'\0')
            ++len;
        size_t split = len;
        while (split > 0 && id[split - 1] != L'\\')
            --split;
        if (split > 0 && split < len) {
            uint32_t s = state::seed() ^ SALT_SETUP ^ static_cast<uint32_t>(split);
            for (size_t i = split; i < len; ++i) {
                uint32_t old = static_cast<uint32_t>(id[i]);
                uint32_t rot = (old * 0x9E3779B9u);
                rot = (rot << 5) | (rot >> 27);
                s ^= rot;
                s = (s * 0x85EBCA6Bu) ^ (s >> 13);
                id[i] = static_cast<wchar_t>(HEX_UPPER[s & 15]);
            }
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_SETUP, static_cast<uint64_t>(ok), buf_len, 0);
    return ok;
}

LSTATUS WINAPI hook_reg_qexa(HKEY key, LPCSTR value, LPDWORD reserved, LPDWORD kind, LPBYTE data, LPDWORD size) {
    void* real = g_reg_qexa.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegQExAFn>(real)(key, value, reserved, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && is_guid_key_a(value)) {
        spoof_guid_str_a(data, *size, SALT_GUID);
    }
    return st;
}

LSTATUS WINAPI hook_reg_qexw(HKEY key, LPCWSTR value, LPDWORD reserved, LPDWORD kind, LPBYTE data, LPDWORD size) {
    void* real = g_reg_qexw.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegQExWFn>(real)(key, value, reserved, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && is_guid_key_w(value)) {
        spoof_guid_str_w(reinterpret_cast<wchar_t*>(data), *size, SALT_GUID);
    }
    return st;
}

LSTATUS WINAPI hook_reg_getw(HKEY key, LPCWSTR sub_key, LPCWSTR value, DWORD flags, LPDWORD kind, PVOID data,
                             LPDWORD size) {
    void* real = g_reg_getw.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegGetWFn>(real)(key, sub_key, value, flags, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && is_guid_key_w(value)) {
        spoof_guid_str_w(reinterpret_cast<wchar_t*>(data), *size, SALT_GUID);
    }
    return st;
}

void set_once(std::atomic<void*>& slot, uintptr_t real) {
    if (real == 0) return;
    void* expected = nullptr;
    slot.compare_exchange_strong(expected, reinterpret_cast<void*>(real), std::memory_order_acq_rel,
                                 std::memory_order_acquire);
}

} // namespace

bool is_guid_key_a(const char* name) {
    size_t n = 0;
    if (!name) return false;
    while (name[n] != '\0') {
        if (++n > 32) return false;
    }
    return eq_ignore_case(name, n, "MachineGuid", 11) || eq_ignore_case(name, n, "HwProfileGuid", 13);
}

bool is_guid_key_w(const wchar_t* name) {
    return wstr_eq_ignore_case(name, "MachineGuid") || wstr_eq_ignore_case(name, "HwProfileGuid");
}

uint32_t derive_seed(const uint8_t* tag, size_t tag_len, const uint8_t* material, size_t mat_len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < tag_len; ++i) {
        hash ^= tag[i];
        hash *= 0x00000100000001B3ULL;
    }
    for (size_t i = 0; i < mat_len; ++i) {
        hash ^= material[i];
        hash *= 0x00000100000001B3ULL;
    }
    uint64_t mixed = (hash ^ (hash >> 33)) * 0xff51afd7ed558ccdULL;
    uint32_t folded = static_cast<uint32_t>(mixed ^ (mixed >> 33)) ^ static_cast<uint32_t>(hash);
    return folded == 0 ? 0x9E3779B9u : folded;
}

bool seed() {
    if (!config::rand_hwid() && !config::rand_id()) return true;
    uint32_t val = 0;
    if (config::has_hwid_seed()) {
        val = config::hwid_seed();
        state::set_seed(val);
        detlog::trace_fmt("seed profile=0x%08X", val);
        return true;
    }
    if (!config::rotate_hwid() && stable_seed(val)) {
        state::set_seed(val);
        detlog::trace("seed stable");
        return true;
    }
    if (rotating_seed(val)) {
        state::set_seed(val);
        detlog::trace("seed random");
        return true;
    }
    detlog::trace("seed stable");
    if (stable_seed(val)) {
        state::set_seed(val);
        return true;
    }
    return false;
}

bool selftest(uint8_t* base) {
    if (!config::rand_hwid()) return true;
    if (!base || profile::DEVICE_IO_RVA == 0) return false;
    auto* slot = reinterpret_cast<const uintptr_t*>(base + profile::DEVICE_IO_RVA);
    uintptr_t val = *slot;
    uintptr_t want = reinterpret_cast<uintptr_t>(&hook_device_io);
    if (val == want) return true;
    const auto* stub = reinterpret_cast<const uint8_t*>(val);
    if (val > 0x10000 && stub[0] == 0x48 && stub[1] == 0xB8 && stub[10] == 0xFF && stub[11] == 0xE0) {
        uintptr_t target = 0;
        std::memcpy(&target, stub + 2, sizeof(target));
        return target == want;
    }
    return false;
}

uintptr_t wrap_import(const char* symbol, uintptr_t real) {
    if (!config::rand_hwid() || !symbol) return 0;
    if (std::strcmp(symbol, "GetSystemFirmwareTable") == 0) {
        state::set_firmware(reinterpret_cast<void*>(real));
        return reinterpret_cast<uintptr_t>(&hook_firmware);
    }
    if (std::strcmp(symbol, "GetAdaptersAddresses") == 0) {
        state::set_adapters(reinterpret_cast<void*>(real));
        return reinterpret_cast<uintptr_t>(&hook_adapters);
    }
    if (std::strcmp(symbol, "RegQueryValueExA") == 0) {
        set_once(g_reg_qexa, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qexa);
    }
    if (std::strcmp(symbol, "RegQueryValueExW") == 0) {
        set_once(g_reg_qexw, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qexw);
    }
    if (std::strcmp(symbol, "RegGetValueW") == 0) {
        set_once(g_reg_getw, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_getw);
    }
    if (std::strcmp(symbol, "GetVolumeInformationW") == 0) {
        set_once(g_vol_info, real);
        return reinterpret_cast<uintptr_t>(&hook_vol_info);
    }
    if (std::strcmp(symbol, "DeviceIoControl") == 0) {
        set_once(g_device_io, real);
        return reinterpret_cast<uintptr_t>(&hook_device_io);
    }
    if (std::strcmp(symbol, "GetComputerNameW") == 0) {
        set_once(g_comp_name, real);
        return reinterpret_cast<uintptr_t>(&hook_comp_name);
    }
    if (std::strcmp(symbol, "SetupDiGetDeviceInstanceIdW") == 0) {
        set_once(g_setup_id, real);
        return reinterpret_cast<uintptr_t>(&hook_setup_instance_id);
    }
    return 0;
}

} // namespace hwid
