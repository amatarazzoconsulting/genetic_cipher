// gcgen_templates.hpp - text templates for the code gcgen emits.
// Placeholders (@NAME@) are substituted by gcgen; nothing here is spliced with
// operator<< (the old R"TEST(...)" / R"PY(...)" splice bug cannot recur).
#ifndef GCGEN_TEMPLATES_HPP
#define GCGEN_TEMPLATES_HPP

// ============================================================ core helpers ==
static const char* kTplCoreHelpers = R"GCT(
using bytes = std::vector<uint8_t>;
inline void put32(bytes& v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back(uint8_t(x >> (8 * i))); }
inline void put64(bytes& v, uint64_t x) { for (int i = 0; i < 8; ++i) v.push_back(uint8_t(x >> (8 * i))); }
inline uint32_t get32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t get64(const uint8_t* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

// Everything the key schedule depends on. Mirrors the library's own setters:
// set_password / set_electronic_password / set_seed (+ named parameters).
struct creds {
    bytes pw, ep, seed;
    std::map<std::string, bytes> params;
};

inline void set_param(creds& k, const std::string& name, const uint8_t* p, size_t n) {
    for (size_t i = 0; i < kParamCount; ++i) {
        if (name != kParamName[i]) continue;
        const int kind = kParamKind[i];                 // 0 u64, 1 u32, 2 bool, 3 text, 4 bytes
        if ((kind == 0 && n != 8) || (kind == 1 && n != 4) || (kind == 2 && n != 1))
            throw std::runtime_error("params: '" + name + "' has the wrong size");
        if (n == 0) k.params[name].clear(); else k.params[name].assign(p, p + n);
        return;
    }
    throw std::runtime_error("params: unknown parameter '" + name + "'");
}

// Canonical TLV in declaration order with defaults filled in: the same logical
// inputs always give the same blob.
inline bytes canonical_params(const creds& k) {
    bytes out;
    for (size_t i = 0; i < kParamCount; ++i) {
        const auto it = k.params.find(kParamName[i]);
        bytes v;
        if (it != k.params.end()) v = it->second;
        else if (kParamRequired[i]) throw std::runtime_error(std::string("params: missing required '") + kParamName[i] + "'");
        else v = default_param(i);
        put32(out, uint32_t(i)); put32(out, uint32_t(v.size()));
        out.insert(out.end(), v.begin(), v.end());
    }
    return out;
}

// The wide API seed handed to the library: params + user seed + per-call context,
// each length-prefixed so field boundaries are unambiguous.
inline bytes api_seed(const creds& k, const bytes& extra) {
    const bytes canon = canonical_params(k);
    bytes s = {'G', 'C', 'S', '2'};
    put32(s, uint32_t(canon.size())); s.insert(s.end(), canon.begin(), canon.end());
    put32(s, uint32_t(k.seed.size())); s.insert(s.end(), k.seed.begin(), k.seed.end());
    put32(s, uint32_t(extra.size())); s.insert(s.end(), extra.begin(), extra.end());
    return s;
}

template<bool Aead, class C>
inline void apply_keys(C& c, const creds& k, const bytes& extra) {
    const bytes seed = api_seed(k, extra);
    c.set_password(gc::const_byte_span(k.pw.data(), k.pw.size()));
    c.set_electronic_password(gc::const_byte_span(k.ep.data(), k.ep.size()));
    c.set_seed(gc::const_byte_span(seed.data(), seed.size()));
    if constexpr (Aead) {
        genetic_seed::Shake256 h;
        h.absorb_field(std::string_view("gcgen/aead-key/v1"));
        h.absorb_field(std::span<const uint8_t>(k.pw));
        h.absorb_field(std::span<const uint8_t>(k.ep));
        h.absorb_field(std::span<const uint8_t>(seed));
        std::array<uint8_t, 32> key{};
        h.squeeze(key.data(), key.size());
        c.set_chacha20_poly1305_key(key);
        genetic_seed::secure_zero(key.data(), key.size());
        if constexpr (kAadIndex >= 0) {
            const auto it = k.params.find(kParamName[kAadIndex]);
            const bytes aad = it != k.params.end() ? it->second : default_param(kAadIndex);
            c.set_chacha20_poly1305_aad(gc::const_byte_span(aad.data(), aad.size()));
        }
    }
}

// Length framing: 8-byte LE length, payload, zero pad to kUnitBytes. kUnitBytes is
// chosen so the bit count is a whole number of elements for every width in use,
// which makes the byte form of the ciphertext round-trip exactly.
inline size_t round_up(size_t n) { return (n + kUnitBytes - 1) / kUnitBytes * kUnitBytes; }
inline bytes frame(const bytes& in) {
    bytes out(round_up(8 + in.size()), 0);
    for (int i = 0; i < 8; ++i) out[i] = uint8_t(uint64_t(in.size()) >> (8 * i));
    std::copy(in.begin(), in.end(), out.begin() + 8);
    return out;
}
inline bytes unframe(const bytes& b) {
    if (b.size() < 8) throw std::runtime_error("decryption failed: input too short");
    const uint64_t len = get64(b.data());
    if (len == 0 || len > b.size() - 8 || round_up(size_t(8 + len)) != b.size())
        throw std::runtime_error("decryption failed: invalid frame (wrong key, parameters, or corrupted data)");
    return bytes(b.begin() + 8, b.begin() + 8 + size_t(len));
}

inline bytes transform(const creds& k, const bytes& in, bool fwd, size_t kdf_override = 0) {
    if (in.empty()) throw std::runtime_error("empty input");
    gc::container_t c(kContainerChunk, @MODE@);
    if (fwd) { const bytes f = frame(in); c.append_bytes(f.data(), f.size()); }
    else c.append_bytes(in.data(), in.size());
    pipeline_t cipher;
    auto st = pipeline_settings();
    if (kdf_override) st.key_derivation_rounds = kdf_override;
    cipher.set_settings(st);
    apply_keys<kHasAead>(cipher, k, bytes{});
    if (fwd) cipher.encrypt_container(c); else cipher.decrypt_container(c);
    bytes out = c.to_bytes();
    return fwd ? out : unframe(out);
}

// Pools: the schedule depends only on (seed, rounds, lo, hi, N), never on the data
// or the key, so decrypt regenerates it and walks it backwards. Every round has its
// own key context (member, round index), so repeating a member never repeats a
// keystream.
template<size_t... Idx>
struct gc_pool_t {
    static constexpr size_t N = sizeof...(Idx);
    static_assert(N > 0, "pool needs members");
    static constexpr size_t kIdx[N] = {Idx...};
    struct step { size_t pos; uint64_t round; };

    static std::vector<step> schedule(uint64_t seed, size_t rounds, size_t lo, size_t hi,
                                      int selection, int rotation, int traversal, int scope,
                                      const std::vector<size_t>& sequence,
                                      const std::vector<uint32_t>& weights) {
        if (!rounds || !lo || hi < lo) throw std::runtime_error("invalid pool run range/round count");
        if (selection == 3 && weights.size() != N) throw std::runtime_error("weighted_random requires one weight per member");
        if (selection == 4 && sequence.empty()) throw std::runtime_error("sequence selection requires a non-empty sequence");
        genetic_seed::Shake256 h;
        h.absorb_field(std::string_view("gcgen/pool-schedule/v2"));
        h.absorb_u64(seed); h.absorb_u64(rounds); h.absorb_u64(N);
        h.absorb_u64(lo); h.absorb_u64(hi); h.absorb_u64(uint64_t(selection));
        h.absorb_u64(uint64_t(rotation)); h.absorb_u64(uint64_t(traversal)); h.absorb_u64(uint64_t(scope));
        for (size_t v : sequence) h.absorb_u64(v);
        for (uint32_t v : weights) h.absorb_u64(v);
        auto draw = [&h](uint64_t n) { uint8_t b[8]; h.squeeze(b, 8); return n ? get64(b) % n : 0; };

        std::vector<size_t> order(N);
        std::iota(order.begin(), order.end(), size_t(0));
        if (rotation == 1) std::reverse(order.begin(), order.end());
        else if (rotation == 2 && N > 2) {
            for (size_t i = N - 1; i-- > 1;) order.push_back(i);
        } else if (rotation == 3 || selection == 2) {
            for (size_t i = order.size(); i > 1; --i) std::swap(order[i - 1], order[size_t(draw(i))]);
        }

        std::vector<step> out; out.reserve(rounds);
        size_t cursor = 0, rr = 0; uint64_t round_id = 0;
        while (out.size() < rounds) {
            size_t pos = 0;
            if (traversal != 0) {
                pos = order[cursor++ % order.size()];
            } else {
                switch (selection) {
                case 0: pos = size_t(draw(N)); break;                         // random
                case 1: pos = order[rr++ % order.size()]; break;              // round robin in rotated order
                case 2: pos = order[cursor++ % order.size()]; break;          // shuffle cycle
                case 3: {
                    uint64_t total = 0; for (uint32_t w : weights) total += w;
                    if (!total) throw std::runtime_error("weighted_random weights sum to zero");
                    uint64_t pick = draw(total); pos = 0;
                    for (; pos < N; ++pos) { if (pick < weights[pos]) break; pick -= weights[pos]; }
                    if (pos == N) pos = N - 1;
                    break;
                }
                case 4: pos = sequence[cursor++ % sequence.size()]; break;
                default: throw std::runtime_error("unknown pool selection policy");
                }
            }
            const size_t run = scope == 1 ? 1 : lo + size_t(draw(hi - lo + 1));
            for (size_t j = 0; j < run && out.size() < rounds; ++j) out.push_back({pos, round_id++});
        }
        return out;
    }
    template<size_t P>
    static void run(gc::container_t& d, const creds& k, uint64_t seed, uint64_t round, bool fwd) {
        using M = member<kIdx[P]>;
        typename M::type c;
        c.set_settings(M::settings());
        bytes extra = {'P', 'O', 'O', 'L'};
        put64(extra, seed); put64(extra, round); put64(extra, kIdx[P]);
        apply_keys<false>(c, k, extra);
        const auto saved = d.global_mode();
        if (M::mode != saved) d.reinterpret_width(M::mode);
        if (fwd) c.encrypt_container(d); else c.decrypt_container(d);
        if (M::mode != saved) d.reinterpret_width(saved);
    }
    template<size_t... Ps>
    static void dispatch(std::index_sequence<Ps...>, size_t pos, gc::container_t& d,
                         const creds& k, uint64_t seed, uint64_t round, bool fwd) {
        using Fn = void (*)(gc::container_t&, const creds&, uint64_t, uint64_t, bool);
        static constexpr Fn table[] = {&run<Ps>...};
        if (pos >= N) throw std::runtime_error("pool schedule member index out of range");
        table[pos](d, k, seed, round, fwd);
    }
    static void apply(gc::container_t& d, const creds& k, uint64_t seed, size_t rounds,
                      size_t lo, size_t hi, int selection, int rotation, int traversal, int scope,
                      const std::vector<size_t>& sequence, const std::vector<uint32_t>& weights, bool fwd) {
        const auto s = schedule(seed, rounds, lo, hi, selection, rotation, traversal, scope, sequence, weights);
        if (fwd) { for (const auto& st : s) dispatch(std::make_index_sequence<N>{}, st.pos, d, k, seed, st.round, true); }
        else { for (size_t i = s.size(); i-- > 0;) dispatch(std::make_index_sequence<N>{}, s[i].pos, d, k, seed, s[i].round, false); }
    }
};

template<class Pool>
inline bytes pool_run(const creds& k, uint64_t seed, size_t rounds, size_t lo, size_t hi,
                      int selection, int rotation, int traversal, int scope,
                      const std::vector<size_t>& sequence, const std::vector<uint32_t>& weights,
                      const bytes& in, bool fwd) {
    if (in.empty()) throw std::runtime_error("empty input");
    if (rounds == 0) throw std::runtime_error("pool rounds must be >= 1");
    gc::container_t c(kContainerChunk, @MODE@);
    if (fwd) { const bytes f = frame(in); c.append_bytes(f.data(), f.size()); }
    else c.append_bytes(in.data(), in.size());
    Pool::apply(c, k, seed, rounds, lo, hi, selection, rotation, traversal, scope, sequence, weights, fwd);
    bytes out = c.to_bytes();
    return fwd ? out : unframe(out);
}
)GCT";

// ================================================================ C ABI =====
static const char* kTplComponent = R"GCT(
#include "@NAME@_core.hpp"
namespace core = @NAME@_core;

#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

// Return codes. Negative = error (message via gc_last_error()).
enum { GC_OK = 0, GC_TOO_SMALL = 1, GC_EMPTY = -1, GC_FAIL = -2, GC_ARG = -3 };
static thread_local std::string g_err;
struct gc_handle { core::creds k; };

GC_EXPORT uint32_t    gc_abi_version(void)       { return 2; }
GC_EXPORT const char* gc_component_name(void)    { return "@NAME@"; }
GC_EXPORT const char* gc_component_version(void) { return "@VERSION@"; }
GC_EXPORT const char* gc_prng_name(void)         { return "@PRNG@"; }
GC_EXPORT uint64_t    gc_width_bits(void)        { return core::kWidthBits; }
GC_EXPORT uint64_t    gc_stage_count(void)       { return core::pipeline_t::operation_count; }
GC_EXPORT const char* gc_last_error(void)        { return g_err.c_str(); }
GC_EXPORT const char* gc_params_schema(void)     { return core::params_schema(); }

// ---- cipher object: same verbs as the library -------------------------------
GC_EXPORT void* gc_cipher_create(void) { try { return new gc_handle; } catch (...) { return nullptr; } }
GC_EXPORT void  gc_cipher_destroy(void* h) {
    if (!h) return;
    auto* c = static_cast<gc_handle*>(h);
    for (auto* v : {&c->k.pw, &c->k.ep, &c->k.seed}) genetic_seed::secure_zero(v->data(), v->size());
    delete c;
}
GC_EXPORT int gc_set_password(void* h, const uint8_t* p, size_t n) {
    if (!h || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(h)->k.pw; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int gc_set_electronic_password(void* h, const uint8_t* p, size_t n) {
    if (!h || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(h)->k.ep; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int gc_set_seed(void* h, const uint8_t* p, size_t n) {
    if (!h || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(h)->k.seed; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int gc_set_param(void* h, const char* name, const uint8_t* p, size_t n) {
    g_err.clear();
    if (!h || !name || (!p && n)) return GC_ARG;
    try { core::set_param(static_cast<gc_handle*>(h)->k, name, p, n); return GC_OK; }
    catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
}

static int finish(const core::bytes& b, uint8_t* out, size_t cap, size_t* n) {
    *n = b.size();
    if (!out || cap < b.size()) return GC_TOO_SMALL;
    std::memcpy(out, b.data(), b.size());
    return GC_OK;
}
static int crypt(void* h, const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!h || !n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) { g_err = "empty input"; return GC_EMPTY; }
    try {
        return finish(core::transform(static_cast<gc_handle*>(h)->k, core::bytes(in, in + inlen), fwd), out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}
GC_EXPORT int gc_encrypt(void* h, const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return crypt(h, in, inlen, out, cap, n, true);
}
GC_EXPORT int gc_decrypt(void* h, const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return crypt(h, in, inlen, out, cap, n, false);
}

// ---- pools --------------------------------------------------------------------
GC_EXPORT uint64_t gc_pool_count(void) { return @POOL_COUNT@; }
GC_EXPORT const char* gc_pool_name(uint64_t i) {
    switch (i) {
@POOL_NAMES@
    default: return "";
    }
}
GC_EXPORT uint64_t gc_pool_members(uint64_t i) {
    switch (i) {
@POOL_SIZES@
    default: return 0;
    }
}
static int pool_crypt(void* h, uint64_t which, uint64_t rounds, uint64_t seed,
                      const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!h || !n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) { g_err = "empty input"; return GC_EMPTY; }
    if (rounds == 0) { g_err = "rounds must be >= 1"; return GC_ARG; }
    try {
        const auto& k = static_cast<gc_handle*>(h)->k;
        const core::bytes src(in, in + inlen);
        core::bytes r;
        switch (which) {
@POOL_CASES@
        default: g_err = "no such pool"; return GC_ARG;
        }
        return finish(r, out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}
GC_EXPORT int gc_pool_encrypt(void* h, uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) {
    return pool_crypt(h, w, r, s, in, n, out, cap, on, true);
}
GC_EXPORT int gc_pool_decrypt(void* h, uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) {
    return pool_crypt(h, w, r, s, in, n, out, cap, on, false);
}
)GCT";

// =============================================================== loader =====
static const char* kTplLoader = R"GCT(
#pragma once
#include "gc_libseal.hpp"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>
#if defined(_WIN32)
# include <windows.h>
#else
# include <dlfcn.h>
# include <unistd.h>
# include <sys/mman.h>
# include <sys/stat.h>
# include <fcntl.h>
#endif

namespace gc_loader_@NAME@ {

// Two pins. kPinnedFileHash covers the file on disk (sealed or plain);
// kPinnedPlainHash covers the library after unsealing. Both are checked on the
// bytes that are then loaded from memory, so there is no check-then-load race.
// Pinning is tamper DETECTION (an attacker who can rewrite the library can
// rewrite a hash stored beside it); the seal MAC authenticates against anyone
// without the library key.
inline constexpr const char* kLibraryFile = "@LIBFILE@";
inline constexpr const char* kPinnedFileHash = "@FILEHASH@";
inline constexpr const char* kPinnedPlainHash = "@PLAINHASH@";
inline constexpr bool kSealed = @SEALED@;
inline constexpr uint32_t kAbiVersion = 2;

// Default library location: next to the running executable, else the working directory.
inline std::string default_library_path() {
#if defined(__linux__)
    char buf[4096]; const auto n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n > 0) {
        std::string exe(buf, size_t(n)); const auto slash = exe.find_last_of('/');
        if (slash != std::string::npos) {
            const std::string cand = exe.substr(0, slash + 1) + kLibraryFile;
            if (std::ifstream(cand, std::ios::binary)) return cand;
        }
    }
#endif
    return kLibraryFile;
}

inline std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("gc_loader: cannot read " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

class component {
    void* h_ = nullptr;
    std::string why_;     // last dlerror()
    std::string tmp_;     // temp file path where an in-memory image is unavailable
    template<typename T> T sym(const char* n) const {
#if defined(_WIN32)
        return reinterpret_cast<T>(::GetProcAddress(reinterpret_cast<HMODULE>(h_), n));
#else
        return reinterpret_cast<T>(::dlsym(h_, n));
#endif
    }
    void close() {
        if (h_) {
#if defined(_WIN32)
            ::FreeLibrary(reinterpret_cast<HMODULE>(h_));
#else
            ::dlclose(h_);
#endif
            h_ = nullptr;
        }
        if (!tmp_.empty()) { std::remove(tmp_.c_str()); tmp_.clear(); }
    }
    void load_image(const std::vector<uint8_t>& img) {
#if defined(__linux__)
        const int fd = ::memfd_create("gc_component", MFD_CLOEXEC);
        if (fd >= 0) {
            size_t off = 0;
            while (off < img.size()) {
                const auto n = ::write(fd, img.data() + off, img.size() - off);
                if (n <= 0) { ::close(fd); throw std::runtime_error("gc_loader: memfd write failed"); }
                off += size_t(n);
            }
            h_ = ::dlopen(("/proc/self/fd/" + std::to_string(fd)).c_str(), RTLD_NOW | RTLD_LOCAL);
            if (!h_) { const char* e = ::dlerror(); if (e) why_ = e; }
            ::close(fd);
            if (h_) return;
        }
#endif
        // Fallback: private temp file (0600), removed as soon as it is mapped / on close.
#if defined(_WIN32)
        char dir[MAX_PATH], name[MAX_PATH];
        ::GetTempPathA(MAX_PATH, dir); ::GetTempFileNameA(dir, "gc", 0, name);
        tmp_ = std::string(name) + ".dll"; std::remove(name);
#else
        char tmpl[] = "/tmp/gcXXXXXX";
        const int tfd = ::mkstemp(tmpl);
        if (tfd < 0) throw std::runtime_error("gc_loader: cannot create temp file");
        ::fchmod(tfd, 0600); ::close(tfd);
        tmp_ = tmpl;
#endif
        { std::ofstream o(tmp_, std::ios::binary);
          o.write(reinterpret_cast<const char*>(img.data()), std::streamsize(img.size())); }
#if defined(_WIN32)
        h_ = ::LoadLibraryA(tmp_.c_str());
#else
        h_ = ::dlopen(tmp_.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (h_) { std::remove(tmp_.c_str()); tmp_.clear(); }
#endif
        if (!h_) {
#if !defined(_WIN32)
            const char* e = ::dlerror(); if (e) why_ = e;
#endif
            throw std::runtime_error("gc_loader: cannot load library image: " + why_);
        }
    }

    using create_fn  = void* (*)();
    using destroy_fn = void (*)(void*);
    using set_fn     = int (*)(void*, const uint8_t*, size_t);
    using param_fn   = int (*)(void*, const char*, const uint8_t*, size_t);
    using crypt_fn   = int (*)(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);
    using pool_fn    = int (*)(void*, uint64_t, uint64_t, uint64_t, const uint8_t*, size_t,
                               uint8_t*, size_t, size_t*);
    create_fn create_ = nullptr; destroy_fn destroy_ = nullptr;
    set_fn set_pw_ = nullptr, set_ep_ = nullptr, set_seed_ = nullptr;
    param_fn set_param_ = nullptr;
    crypt_fn encrypt_ = nullptr, decrypt_ = nullptr;
    pool_fn pool_enc_ = nullptr, pool_dec_ = nullptr;
    const char* (*last_error_)() = nullptr;
    const char* (*schema_)() = nullptr;
    const char* (*pool_name_)(uint64_t) = nullptr;
    uint64_t (*pool_members_)(uint64_t) = nullptr;
    uint64_t width_ = 0, stages_ = 0, pools_ = 0;

public:
    // key: library key for a sealed build; defaults to $GC_LIBRARY_KEY.
    explicit component(const std::string& path_in = {}, std::string key = {}) {
        const std::string path = path_in.empty() ? default_library_path() : path_in;
        auto file = slurp(path);
        if (gc_libseal::hash_hex(file) != kPinnedFileHash)
            throw std::runtime_error("gc_loader: integrity check failed for " + path);
        std::vector<uint8_t> lib;
        if constexpr (kSealed) {
            if (key.empty()) { const char* e = std::getenv("GC_LIBRARY_KEY"); if (e) key = e; }
            if (key.empty()) throw std::runtime_error("gc_loader: sealed component needs a library key (GC_LIBRARY_KEY)");
            lib = gc_libseal::open(file, key);
            if (gc_libseal::hash_hex(lib) != kPinnedPlainHash)
                throw std::runtime_error("gc_loader: decrypted library failed its hash check");
        } else {
            lib = std::move(file);
        }
        load_image(lib);
        auto abi = sym<uint32_t (*)()>("gc_abi_version");
        if (!abi || abi() != kAbiVersion) { close(); throw std::runtime_error("gc_loader: ABI mismatch"); }
        create_ = sym<create_fn>("gc_cipher_create");   destroy_ = sym<destroy_fn>("gc_cipher_destroy");
        set_pw_ = sym<set_fn>("gc_set_password");       set_ep_ = sym<set_fn>("gc_set_electronic_password");
        set_seed_ = sym<set_fn>("gc_set_seed");         set_param_ = sym<param_fn>("gc_set_param");
        encrypt_ = sym<crypt_fn>("gc_encrypt");         decrypt_ = sym<crypt_fn>("gc_decrypt");
        pool_enc_ = sym<pool_fn>("gc_pool_encrypt");    pool_dec_ = sym<pool_fn>("gc_pool_decrypt");
        last_error_ = sym<const char* (*)()>("gc_last_error");
        schema_ = sym<const char* (*)()>("gc_params_schema");
        pool_name_ = sym<const char* (*)(uint64_t)>("gc_pool_name");
        pool_members_ = sym<uint64_t (*)(uint64_t)>("gc_pool_members");
        if (auto f = sym<uint64_t (*)()>("gc_width_bits")) width_ = f();
        if (auto f = sym<uint64_t (*)()>("gc_stage_count")) stages_ = f();
        if (auto f = sym<uint64_t (*)()>("gc_pool_count")) pools_ = f();
        if (!create_ || !destroy_ || !encrypt_ || !decrypt_ || !set_pw_ || !set_ep_ || !set_seed_ || !set_param_) {
            close(); throw std::runtime_error("gc_loader: missing exports");
        }
    }
    ~component() { close(); }
    component(const component&) = delete;
    component& operator=(const component&) = delete;

    uint64_t width_bits() const { return width_; }
    uint64_t stage_count() const { return stages_; }
    uint64_t pool_count() const { return pools_; }
    std::string params_schema() const { return schema_ ? schema_() : "[]"; }
    std::string pool_name(uint64_t i) const { return pool_name_ ? pool_name_(i) : ""; }
    uint64_t pool_members(uint64_t i) const { return pool_members_ ? pool_members_(i) : 0; }
    std::string last_error() const { return last_error_ ? last_error_() : ""; }

    // Cipher object with the library's own verbs.
    class cipher {
        const component* c_; void* h_;
        void check(int rc, const char* what) const {
            if (rc != 0) throw std::runtime_error(std::string("gc_loader: ") + what + ": " + c_->last_error());
        }
        static const uint8_t* ptr(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }
    public:
        explicit cipher(const component& c) : c_(&c), h_(c.create_()) {
            if (!h_) throw std::runtime_error("gc_loader: cannot create cipher");
        }
        ~cipher() { if (h_) c_->destroy_(h_); }
        cipher(cipher&& o) noexcept : c_(o.c_), h_(o.h_) { o.h_ = nullptr; }
        cipher(const cipher&) = delete;
        cipher& operator=(const cipher&) = delete;

        cipher& set_password(const std::string& s) { check(c_->set_pw_(h_, ptr(s), s.size()), "set_password"); return *this; }
        cipher& set_electronic_password(const std::string& s) { check(c_->set_ep_(h_, ptr(s), s.size()), "set_electronic_password"); return *this; }
        cipher& set_seed(const std::string& s) { check(c_->set_seed_(h_, ptr(s), s.size()), "set_seed"); return *this; }
        cipher& set_seed(const std::vector<uint8_t>& s) { check(c_->set_seed_(h_, s.data(), s.size()), "set_seed"); return *this; }
        cipher& set_param(const std::string& name, const std::vector<uint8_t>& v) {
            check(c_->set_param_(h_, name.c_str(), v.data(), v.size()), "set_param"); return *this;
        }
        cipher& set_param(const std::string& name, uint64_t v) {   // u64 parameter
            std::vector<uint8_t> b(8); for (int i = 0; i < 8; ++i) b[i] = uint8_t(v >> (8 * i));
            return set_param(name, b);
        }
        cipher& set_param(const std::string& name, const std::string& v) {
            return set_param(name, std::vector<uint8_t>(v.begin(), v.end()));
        }
        std::vector<uint8_t> encrypt(const uint8_t* in, size_t n) const { return run_(c_->encrypt_, in, n, "encrypt"); }
        std::vector<uint8_t> decrypt(const uint8_t* in, size_t n) const { return run_(c_->decrypt_, in, n, "decrypt"); }
        std::vector<uint8_t> encrypt(const std::vector<uint8_t>& v) const { return encrypt(v.data(), v.size()); }
        std::vector<uint8_t> decrypt(const std::vector<uint8_t>& v) const { return decrypt(v.data(), v.size()); }
        std::vector<uint8_t> encrypt(const std::string& s) const { return encrypt(ptr(s), s.size()); }
        std::vector<uint8_t> pool_encrypt(uint64_t pool, uint64_t rounds, uint64_t seed, const std::vector<uint8_t>& v) const {
            return pool_(c_->pool_enc_, pool, rounds, seed, v, "pool_encrypt");
        }
        std::vector<uint8_t> pool_decrypt(uint64_t pool, uint64_t rounds, uint64_t seed, const std::vector<uint8_t>& v) const {
            return pool_(c_->pool_dec_, pool, rounds, seed, v, "pool_decrypt");
        }
    private:
        std::vector<uint8_t> run_(crypt_fn fn, const uint8_t* in, size_t n, const char* what) const {
            size_t need = 0;
            int rc = fn(h_, in, n, nullptr, 0, &need);
            if (rc != 0 && rc != 1) check(rc, what);
            std::vector<uint8_t> out(need); size_t got = 0;
            check(fn(h_, in, n, out.data(), out.size(), &got), what);
            out.resize(got); return out;
        }
        std::vector<uint8_t> pool_(pool_fn fn, uint64_t p, uint64_t r, uint64_t s,
                                   const std::vector<uint8_t>& v, const char* what) const {
            if (!fn) throw std::runtime_error("gc_loader: component has no pools");
            size_t need = 0;
            int rc = fn(h_, p, r, s, v.data(), v.size(), nullptr, 0, &need);
            if (rc != 0 && rc != 1) check(rc, what);
            std::vector<uint8_t> out(need); size_t got = 0;
            check(fn(h_, p, r, s, v.data(), v.size(), out.data(), out.size(), &got), what);
            out.resize(got); return out;
        }
    };
    cipher make_cipher() const { return cipher(*this); }

    // One-shot helpers.
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data, const std::string& password,
                                 const std::string& electronic = {}, const std::string& seed = {}) const {
        auto c = make_cipher(); c.set_password(password).set_electronic_password(electronic).set_seed(seed);
        return c.encrypt(data);
    }
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data, const std::string& password,
                                 const std::string& electronic = {}, const std::string& seed = {}) const {
        auto c = make_cipher(); c.set_password(password).set_electronic_password(electronic).set_seed(seed);
        return c.decrypt(data);
    }
};
} // namespace gc_loader_@NAME@
)GCT";

// ================================================================ python ====
static const char* kTplPython = R"GCT(# Generated by gcgen. ctypes bindings, no build step.
import ctypes as C
import hashlib
import json
import os
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
_LIB = os.path.join(_HERE, "@LIBFILE@")
_PINNED_FILE = "@FILEHASH@"
_PINNED_PLAIN = "@PLAINHASH@"
_SEALED = @SEALED_PY@


class ComponentError(RuntimeError):
    pass


def _absorb_field(b):
    return struct.pack("<Q", len(b)) + b


def _hash_hex(data):
    # SHAKE256-256 with the same framing as gc_libseal.hpp
    return hashlib.shake_256(_absorb_field(b"gc-libseal/v1/hash") + struct.pack("<Q", len(data)) + data).hexdigest(32)


def _f(b):
    return _absorb_field(b)


def _unseal(blob, secret):
    """Mirror of gc_libseal.hpp (SHAKE256 only; hashlib has it in the stdlib)."""
    if not (len(blob) >= 53 and blob[:4] == b"GCLB" and blob[4] == 1):
        raise ComponentError("not a sealed library")
    if not secret:
        raise ComponentError("sealed component needs GC_LIBRARY_KEY")
    sh = lambda data, n: hashlib.shake_256(data).digest(n)
    u64 = lambda v: struct.pack("<Q", v)
    # SeedMaterial::derive(electronic={}, api={}, password=secret, 32 bytes, 20000 rounds)
    pw = secret.encode()
    root = sh(_f(b"genetic-seed/v1/root") + _f(b""), 64)
    st = sh(_f(b"genetic-seed/v1/password") + root + _f(pw), 64)
    for i in range(1, 20000):
        st = sh(_f(b"genetic-seed/v1/iterate") + u64(i) + root + st, 64)
    material = sh(_f(b"genetic-seed/v1/material") + root + _f(b"") + st + u64(32), 32)
    key = sh(_f(b"genetic-seed/v1/expand") + _f(b"gc-libseal/v1/key") + u64(0) + u64(32) + _f(material), 32)
    nonce, ct, tag = blob[5:21], blob[21:-32], blob[-32:]
    want = sh(_f(b"gc-libseal/v1/mac") + _f(key) + nonce + u64(len(ct)) + ct, 32)
    if want != tag:
        raise ComponentError("authentication failed (wrong key or tampered library)")
    out = bytearray(ct)
    ks = hashlib.shake_256(_f(b"gc-libseal/v1/stream") + _f(key) + nonce).digest(len(ct))
    return bytes(a ^ b for a, b in zip(out, ks))


class _Lib:
    def __init__(self, path):
        data = open(path, "rb").read()
        if _hash_hex(data) != _PINNED_FILE:
            raise ComponentError("integrity check failed for " + path)
        if _SEALED:
            data = _unseal(data, os.environ.get("GC_LIBRARY_KEY", ""))
            if _hash_hex(data) != _PINNED_PLAIN:
                raise ComponentError("decrypted library failed its hash check")
        # Load from a verified in-memory image where the platform allows it.
        if hasattr(os, "memfd_create"):
            fd = os.memfd_create("gc_component")
            os.write(fd, data)
            self.d = C.CDLL("/proc/self/fd/%d" % fd)
            os.close(fd)
        else:
            import tempfile
            fd, tmp = tempfile.mkstemp(suffix=os.path.splitext(path)[1])
            os.write(fd, data); os.close(fd)
            self.d = C.CDLL(tmp)
            try: os.unlink(tmp)
            except OSError: pass
        d = self.d
        d.gc_abi_version.restype = C.c_uint32
        for n in ("gc_component_name", "gc_component_version", "gc_prng_name", "gc_last_error", "gc_params_schema"):
            getattr(d, n).restype = C.c_char_p
        for n in ("gc_width_bits", "gc_stage_count", "gc_pool_count"):
            getattr(d, n).restype = C.c_uint64
        d.gc_pool_name.argtypes = [C.c_uint64]; d.gc_pool_name.restype = C.c_char_p
        d.gc_pool_members.argtypes = [C.c_uint64]; d.gc_pool_members.restype = C.c_uint64
        d.gc_cipher_create.restype = C.c_void_p
        d.gc_cipher_destroy.argtypes = [C.c_void_p]
        u8p = C.POINTER(C.c_uint8)
        for n in ("gc_set_password", "gc_set_electronic_password", "gc_set_seed"):
            f = getattr(d, n); f.argtypes = [C.c_void_p, u8p, C.c_size_t]; f.restype = C.c_int
        d.gc_set_param.argtypes = [C.c_void_p, C.c_char_p, u8p, C.c_size_t]; d.gc_set_param.restype = C.c_int
        for n in ("gc_encrypt", "gc_decrypt"):
            f = getattr(d, n)
            f.argtypes = [C.c_void_p, u8p, C.c_size_t, u8p, C.c_size_t, C.POINTER(C.c_size_t)]
            f.restype = C.c_int
        for n in ("gc_pool_encrypt", "gc_pool_decrypt"):
            f = getattr(d, n)
            f.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, u8p, C.c_size_t,
                          u8p, C.c_size_t, C.POINTER(C.c_size_t)]
            f.restype = C.c_int
        if d.gc_abi_version() != 2:
            raise ComponentError("ABI mismatch")


_lib = _Lib(_LIB)
SCHEMA = json.loads(_lib.d.gc_params_schema().decode())


def _b(x):
    if x is None: return b""
    if isinstance(x, str): return x.encode()
    return bytes(x)


def _buf(b):
    return (C.c_uint8 * max(len(b), 1)).from_buffer_copy(b if b else b"\0"), len(b)


def _err(rc):
    m = _lib.d.gc_last_error()
    return ComponentError((m or b"error").decode() + " (rc=%d)" % rc)


class Cipher:
    """Same verbs as the library: set_password, set_electronic_password, set_seed,
    encrypt, decrypt. Parameters are named (see SCHEMA)."""

    def __init__(self, password=b"", electronic=b"", seed=b"", **params):
        self._h = _lib.d.gc_cipher_create()
        if not self._h: raise ComponentError("cannot create cipher")
        self.set_password(password).set_electronic_password(electronic).set_seed(seed)
        for k, v in params.items(): self.set_param(k, v)

    def __del__(self):
        h = getattr(self, "_h", None)
        if h and _lib: _lib.d.gc_cipher_destroy(h)
        self._h = None

    def _set(self, fn, v):
        p, n = _buf(_b(v)); rc = fn(self._h, p, len(_b(v)))
        if rc: raise _err(rc)
        return self

    def set_password(self, v): return self._set(_lib.d.gc_set_password, v)
    def set_electronic_password(self, v): return self._set(_lib.d.gc_set_electronic_password, v)
    def set_seed(self, v): return self._set(_lib.d.gc_set_seed, v)

    def set_param(self, name, value):
        kind = next((p["kind"] for p in SCHEMA if p["name"] == name), None)
        if kind is None: raise ComponentError("unknown parameter " + name)
        if kind == "u64": raw = struct.pack("<Q", int(value))
        elif kind == "u32": raw = struct.pack("<I", int(value))
        elif kind == "bool": raw = bytes([1 if value else 0])
        else: raw = _b(value)
        p, n = _buf(raw); rc = _lib.d.gc_set_param(self._h, name.encode(), p, len(raw))
        if rc: raise _err(rc)
        return self

    def _run(self, fn, data, *pre):
        data = _b(data); src, n = _buf(data)
        need = C.c_size_t(0)
        rc = fn(self._h, *pre, src, len(data), None, 0, C.byref(need))
        if rc not in (0, 1): raise _err(rc)
        out = (C.c_uint8 * max(need.value, 1))(); got = C.c_size_t(0)
        rc = fn(self._h, *pre, src, len(data), out, need.value, C.byref(got))
        if rc: raise _err(rc)
        return bytes(out[:got.value])

    def encrypt(self, data): return self._run(_lib.d.gc_encrypt, data)
    def decrypt(self, data): return self._run(_lib.d.gc_decrypt, data)

    def pool_encrypt(self, pool, rounds, seed, data):
        return self._run(_lib.d.gc_pool_encrypt, data, _pool_index(pool), int(rounds), int(seed))

    def pool_decrypt(self, pool, rounds, seed, data):
        return self._run(_lib.d.gc_pool_decrypt, data, _pool_index(pool), int(rounds), int(seed))


def pools():
    return [{"index": i, "name": _lib.d.gc_pool_name(i).decode(), "members": int(_lib.d.gc_pool_members(i))}
            for i in range(int(_lib.d.gc_pool_count()))]


def _pool_index(p):
    if isinstance(p, int): return p
    for q in pools():
        if q["name"] == p: return q["index"]
    raise ComponentError("no such pool: %s" % p)


def info():
    d = _lib.d
    return {"name": d.gc_component_name().decode(), "version": d.gc_component_version().decode(),
            "prng": d.gc_prng_name().decode(), "abi": int(d.gc_abi_version()),
            "width_bits": int(d.gc_width_bits()), "stages": int(d.gc_stage_count()),
            "pools": pools(), "params": SCHEMA}


def encrypt(data, password="", electronic="", seed="", **params):
    return Cipher(password, electronic, seed, **params).encrypt(data)


def decrypt(data, password="", electronic="", seed="", **params):
    return Cipher(password, electronic, seed, **params).decrypt(data)


if __name__ == "__main__":
    print(json.dumps(info(), indent=2))
)GCT";

// =============================================================== harness ====
static const char* kTplTests = R"GCT(// Generated by gcgen: round-trip, negative and throughput harness.
#include <chrono>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>
#include "@NAME@_loader.hpp"
namespace L = gc_loader_@NAME@;

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("  FAIL line %d: %s\n", __LINE__, #c); ++g_fail; } } while (0)

static std::vector<uint8_t> text(size_t n) {
    static const char* s[] = {"The quick brown fox jumps over the lazy dog. ", "Pack my box with five dozen liquor jugs.\n",
                              "Sphinx of black quartz, judge my vow. ", "0123456789 numbers break up letter statistics. "};
    std::vector<uint8_t> v; uint64_t x = 99; size_t i = 0;
    while (v.size() < n) { x = x * 6364136223846793005ULL + 1442695040888963407ULL; for (const char* p = s[(x >> 33) % 4]; *p; ++p) v.push_back(uint8_t(*p)); ++i; }
    v.resize(n); return v;
}
@REQUIRED_FN@
static bool throws(auto&& f) { try { f(); } catch (const std::exception&) { return true; } return false; }

int main(int argc, char** argv) {
    const std::string lib = (argc > 1) ? argv[1] : std::string();   // empty = beside the executable
    const std::string log = (argc > 2) ? argv[2] : "@NAME@_stats.jsonl";
    std::ofstream out(log, std::ios::app);
    try {
        L::component c(lib);
        std::printf("%s: width=%llu stages=%llu pools=%llu\n", "@NAME@", (unsigned long long)c.width_bits(),
                    (unsigned long long)c.stage_count(), (unsigned long long)c.pool_count());
        std::printf("%9s %13s %10s %10s  %s\n", "bytes", "cipher_bytes", "enc_MBps", "dec_MBps", "result");
        const size_t sizes[] = {1, 15, 16, 17, 1000, 4096, 4097, 16384, 65536, 1048576};
        for (size_t n : sizes) {
            const auto plain = text(n);
            auto e = c.make_cipher(); e.set_password("bench-user").set_electronic_password("bench-electronic").set_seed("api-seed-0123456789");
set_required(e);
            auto t0 = std::chrono::steady_clock::now();
            const auto ct = e.encrypt(plain);
            auto t1 = std::chrono::steady_clock::now();
            auto d = c.make_cipher(); d.set_password("bench-user").set_electronic_password("bench-electronic").set_seed("api-seed-0123456789");
set_required(d);
            const auto pt = d.decrypt(ct);
            auto t2 = std::chrono::steady_clock::now();
            const bool ok = (pt == plain);
            if (!ok) ++g_fail;
            const double mb = double(n) / (1024.0 * 1024.0);
            std::printf("%9zu %13zu %10.2f %10.2f  %s\n", n, ct.size(),
                        mb / std::chrono::duration<double>(t1 - t0).count(), mb / std::chrono::duration<double>(t2 - t1).count(),
                        ok ? "PASS" : "FAIL");
            out << "{\"component\":\"@NAME@\",\"bytes\":" << n << ",\"cipher_bytes\":" << ct.size() << ",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
            // ciphertext of text must not resemble the text
            if (n >= 4096) { size_t same = 0; for (size_t i = 0; i < n && i < ct.size(); ++i) same += (ct[i] == plain[i]); if (same >= n / 50) std::printf("  note: %.1f%% of ciphertext bytes equal the plaintext (permutation-only pipelines keep the byte histogram)\n", 100.0 * double(same) / double(n)); }
        }
        // negative tests
        const auto msg = text(5000);
        { auto e = c.make_cipher(); e.set_password("pw").set_electronic_password("ep").set_seed("s");
set_required(e);
          const auto ct = e.encrypt(msg);
          auto bad = c.make_cipher(); bad.set_password("pX").set_electronic_password("ep").set_seed("s");
set_required(bad);
          CHECK(throws([&] { auto r = bad.decrypt(ct); if (r == msg) throw std::runtime_error("decrypted with wrong key"); }));
          auto bad2 = c.make_cipher(); bad2.set_password("pw").set_electronic_password("ep").set_seed("t");
set_required(bad2);
          CHECK(throws([&] { auto r = bad2.decrypt(ct); if (r == msg) throw std::runtime_error("decrypted with wrong seed"); }));
          auto z = c.make_cipher(); CHECK(throws([&] { z.set_password("pw"); (void)z.encrypt(std::vector<uint8_t>{}); }));
          CHECK(throws([&] { auto y = c.make_cipher(); y.set_param("no_such_param", 1); })); }
        for (uint64_t p = 0; p < c.pool_count(); ++p) {
            const uint64_t rounds = 12, seed = 0xA5A5A5A5A5A5A5A5ULL;
            const auto plain = text(16384);
            auto e = c.make_cipher(); e.set_password("bench-user").set_electronic_password("bench-electronic");
set_required(e);
            const auto ct = e.pool_encrypt(p, rounds, seed, plain);
            auto d = c.make_cipher(); d.set_password("bench-user").set_electronic_password("bench-electronic");
set_required(d);
            const bool ok = d.pool_decrypt(p, rounds, seed, ct) == plain;
            if (!ok) ++g_fail;
            std::printf("pool %-14s %8zu  %s\n", c.pool_name(p).c_str(), ct.size(), ok ? "PASS" : "FAIL");
            out << "{\"component\":\"@NAME@\",\"pool\":\"" << c.pool_name(p) << "\",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
            auto d2 = c.make_cipher(); d2.set_password("bench-user").set_electronic_password("bench-electronic");
set_required(d2);
            CHECK(d2.pool_encrypt(p, rounds, seed ^ 1, plain) != ct);       // schedule depends on the pool seed
        }
        std::printf("%s\n", g_fail ? "FAILED" : "ALL PASS");
        return g_fail ? 1 : 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "harness: %s\n", e.what());
        return 2;
    }
}
)GCT";

// =============================================================== console ====
static const char* kTplConsole = R"GCT(// Generated by gcgen: console interface.
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include "@NAME@_loader.hpp"
namespace L = gc_loader_@NAME@;

static std::string env(const char* k) { const char* v = std::getenv(k); return v ? v : ""; }
static std::vector<uint8_t> read_file(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void write_file(const std::string& p, const std::vector<uint8_t>& b) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p);
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}
static void usage() {
    std::puts(
    "usage: @NAME@_console [--lib PATH] [--param name=value]... <command>\n"
    "  info\n"
    "  encrypt <in> <out>\n"
    "  decrypt <in> <out>\n"
    "  pool list\n"
    "  pool encrypt <name> <rounds> <seed> <in> <out>\n"
    "  pool decrypt <name> <rounds> <seed> <in> <out>\n"
    "credentials come from the environment, never argv (argv is visible in ps):\n"
    "  GC_PASSWORD  GC_ELECTRONIC  GC_SEED   (and GC_LIBRARY_KEY for a sealed component)");
}
int main(int argc, char** argv) {
    std::string libpath;                       // empty = beside the executable
    std::vector<std::pair<std::string, std::string>> params;
    int a = 1;
    for (; a < argc; ++a) {
        const std::string s = argv[a];
        if (s == "--lib" && a + 1 < argc) libpath = argv[++a];
        else if (s == "--param" && a + 1 < argc) {
            const std::string kv = argv[++a]; const auto eq = kv.find('=');
            if (eq == std::string::npos) { usage(); return 2; }
            params.push_back({kv.substr(0, eq), kv.substr(eq + 1)});
        } else break;
    }
    if (a >= argc) { usage(); return 2; }
    try {
        L::component c(libpath);
        auto make = [&] {
            auto k = c.make_cipher();
            k.set_password(env("GC_PASSWORD")).set_electronic_password(env("GC_ELECTRONIC")).set_seed(env("GC_SEED"));
            for (auto& [n, v] : params) {
                if (v.size() && v.find_first_not_of("0123456789") == std::string::npos) k.set_param(n, std::strtoull(v.c_str(), nullptr, 10));
                else k.set_param(n, v);
            }
            return k;
        };
        const std::string cmd = argv[a++];
        if (cmd == "info") {
            std::printf("name=@NAME@ width=%llu stages=%llu pools=%llu\nparams=%s\n", (unsigned long long)c.width_bits(),
                        (unsigned long long)c.stage_count(), (unsigned long long)c.pool_count(), c.params_schema().c_str());
            return 0;
        }
        if (cmd == "encrypt" || cmd == "decrypt") {
            if (a + 2 > argc) { usage(); return 2; }
            const auto in = read_file(argv[a]); auto k = make();
            const auto out = (cmd == "encrypt") ? k.encrypt(in) : k.decrypt(in);
            write_file(argv[a + 1], out);
            std::printf("%zu -> %zu bytes\n", in.size(), out.size());
            return 0;
        }
        if (cmd == "pool" && a < argc) {
            const std::string sub = argv[a++];
            if (sub == "list") {
                for (uint64_t i = 0; i < c.pool_count(); ++i)
                    std::printf("%llu  %-16s members=%llu\n", (unsigned long long)i, c.pool_name(i).c_str(), (unsigned long long)c.pool_members(i));
                return 0;
            }
            if ((sub == "encrypt" || sub == "decrypt") && a + 5 <= argc) {
                uint64_t which = c.pool_count();
                for (uint64_t i = 0; i < c.pool_count(); ++i) if (c.pool_name(i) == argv[a]) which = i;
                if (which == c.pool_count()) { std::fprintf(stderr, "no such pool\n"); return 2; }
                const auto in = read_file(argv[a + 3]); auto k = make();
                const uint64_t rounds = std::strtoull(argv[a + 1], nullptr, 0), seed = std::strtoull(argv[a + 2], nullptr, 0);
                const auto out = (sub == "encrypt") ? k.pool_encrypt(which, rounds, seed, in) : k.pool_decrypt(which, rounds, seed, in);
                write_file(argv[a + 4], out);
                std::printf("%zu -> %zu bytes\n", in.size(), out.size());
                return 0;
            }
        }
        usage(); return 2;
    } catch (const std::exception& e) { std::fprintf(stderr, "%s\n", e.what()); return 1; }
}
)GCT";

// ============================================================= file proc ====
static const char* kTplFiles = R"GCT(// Generated by gcgen: file / directory processor (pipeline compiled in).
#include "@NAME@_core.hpp"
namespace core = @NAME@_core;
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>
namespace fs = std::filesystem;

// * and ? stop at '/', ** crosses directories.
static bool glob_match(const char* p, const char* s) {
    if (!*p) return !*s;
    if (p[0] == '*' && p[1] == '*') {
        const char* q = p + 2; if (*q == '/') ++q;
        for (const char* t = s;; ++t) { if (glob_match(q, t)) return true; if (!*t) break; }
        return false;
    }
    if (*p == '*') { for (const char* t = s;; ++t) { if (glob_match(p + 1, t)) return true; if (!*t || *t == '/') break; } return false; }
    if (*p == '?') return *s && *s != '/' && glob_match(p + 1, s + 1);
    return *p == *s && *s && glob_match(p + 1, s + 1);
}
static std::string env(const char* k) { const char* v = std::getenv(k); return v ? v : ""; }
static core::bytes read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p.string());
    return core::bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void write_file(const fs::path& p, const core::bytes& b) {
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p.string());
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}
struct job { fs::path source, relative; };
static void collect(const std::string& pattern, bool recursive, std::vector<job>& out) {
    fs::path pat(pattern);
    if (fs::is_directory(pat)) {
        auto add = [&](const fs::directory_entry& e) { if (e.is_regular_file()) out.push_back({e.path(), fs::relative(e.path(), pat)}); };
        if (recursive) for (auto& e : fs::recursive_directory_iterator(pat)) add(e);
        else for (auto& e : fs::directory_iterator(pat)) add(e);
        return;
    }
    if (fs::is_regular_file(pat)) { out.push_back({pat, pat.filename()}); return; }
    fs::path base = pat.parent_path(); if (base.empty()) base = ".";
    if (!fs::exists(base)) return;
    const std::string full = (base / pat.filename()).generic_string();
    auto walk = [&](auto&& self, const fs::path& dir) -> void {
        for (auto& e : fs::directory_iterator(dir)) {
            if (e.is_regular_file() && glob_match(full.c_str(), e.path().generic_string().c_str()))
                out.push_back({e.path(), fs::relative(e.path(), base)});
            if (e.is_directory() && (recursive || pat.filename().string().find("**") != std::string::npos)) self(self, e.path());
        }
    };
    walk(walk, base);
}
static void usage() {
    std::puts(
    "commands:\n"
    "  encrypt <path|glob|dir>... --out DIR [--recursive] [--suffix .gc]\n"
    "  decrypt <path|glob|dir>... --out DIR [--recursive] [--suffix .gc]\n"
    "  list    <path|glob|dir>... [--recursive]\n"
    "  bundle   <dir> --out FILE [--recursive]     one encrypted archive\n"
    "  unbundle <FILE> --out DIR\n"
    "params: --param name=value (repeatable)\n"
    "credentials: GC_PASSWORD, GC_ELECTRONIC, GC_SEED");
}
int main(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }
    const std::string cmd = argv[1];
    std::vector<std::string> inputs; std::string outdir, suffix = ".gc"; bool recursive = false;
    core::creds k;
    { const std::string p = env("GC_PASSWORD"), e = env("GC_ELECTRONIC"), s = env("GC_SEED");   // one string object per range
      k.pw.assign(p.begin(), p.end()); k.ep.assign(e.begin(), e.end()); k.seed.assign(s.begin(), s.end()); }
    try {
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : std::string{}; };
            if (a == "--out") outdir = next();
            else if (a == "--suffix") suffix = next();
            else if (a == "--recursive") recursive = true;
            else if (a == "--param") {
                const std::string kv = next(); const auto eq = kv.find('=');
                if (eq == std::string::npos) throw std::runtime_error("--param needs name=value");
                const std::string n = kv.substr(0, eq), v = kv.substr(eq + 1);
                core::bytes raw(v.begin(), v.end());
                for (size_t j = 0; j < core::kParamCount; ++j) if (n == core::kParamName[j]) {
                    const int kind = core::kParamKind[j];
                    if (kind == 0) { raw.clear(); core::put64(raw, std::strtoull(v.c_str(), nullptr, 0)); }
                    else if (kind == 1) { raw.clear(); core::put32(raw, uint32_t(std::strtoul(v.c_str(), nullptr, 0))); }
                    else if (kind == 2) raw = {uint8_t(v == "1" || v == "yes" || v == "true")};
                }
                core::set_param(k, n, raw.data(), raw.size());
            } else inputs.push_back(a);
        }
        if (cmd == "unbundle") {
            if (inputs.size() != 1 || outdir.empty()) { usage(); return 2; }
            const auto blob = core::transform(k, read_file(inputs[0]), false);
            size_t pos = 0;
            auto need = [&](size_t n) { if (blob.size() - pos < n) throw std::runtime_error("archive truncated"); };
            need(4); const uint32_t count = core::get32(blob.data()); pos = 4;
            for (uint32_t i = 0; i < count; ++i) {
                need(4); const uint32_t nl = core::get32(blob.data() + pos); pos += 4;
                need(nl); std::string name(blob.begin() + pos, blob.begin() + pos + nl); pos += nl;
                if (name.empty() || name.find('/') != std::string::npos || name.find('\\') != std::string::npos || name == "..")
                    throw std::runtime_error("unsafe name in archive: " + name);
                need(4); const uint32_t dl = core::get32(blob.data() + pos); pos += 4;
                need(dl); write_file(fs::path(outdir) / name, core::bytes(blob.begin() + pos, blob.begin() + pos + dl)); pos += dl;
                std::printf("extracted %s (%u bytes)\n", name.c_str(), dl);
            }
            return 0;
        }
        std::vector<job> jobs;
        for (const auto& in : inputs) collect(in, recursive, jobs);
        if (jobs.empty()) { std::fprintf(stderr, "no matching files\n"); return 1; }
        if (cmd == "list") {
            for (const auto& j : jobs) std::printf("%10llu  %s\n", (unsigned long long)fs::file_size(j.source), j.relative.generic_string().c_str());
            return 0;
        }
        if (cmd == "bundle") {
            if (outdir.empty()) { std::fprintf(stderr, "--out required\n"); return 2; }
            std::set<std::string> seen;
            for (const auto& j : jobs) if (!seen.insert(j.source.filename().string()).second) {
                std::fprintf(stderr, "bundle refused: duplicate basename '%s' (the archive is keyed by basename)\n", j.source.filename().string().c_str());
                return 1;
            }
            core::bytes blob; core::put32(blob, uint32_t(jobs.size()));
            for (const auto& j : jobs) {
                const auto b = read_file(j.source); const std::string n = j.source.filename().string();
                core::put32(blob, uint32_t(n.size())); blob.insert(blob.end(), n.begin(), n.end());
                core::put32(blob, uint32_t(b.size())); blob.insert(blob.end(), b.begin(), b.end());
            }
            const auto ct = core::transform(k, blob, true);
            write_file(outdir, ct);
            std::printf("bundled %zu files -> %zu bytes\n", jobs.size(), ct.size());
            return 0;
        }
        if (cmd != "encrypt" && cmd != "decrypt") { usage(); return 2; }
        if (outdir.empty()) { std::fprintf(stderr, "--out required\n"); return 2; }
        size_t done = 0, failed = 0;
        for (const auto& j : jobs) {
            try {
                const auto b = read_file(j.source);
                if (b.empty()) throw std::runtime_error("empty file");
                const auto r = core::transform(k, b, cmd == "encrypt");
                fs::path dest = fs::path(outdir) / j.relative;
                if (cmd == "encrypt") dest += suffix; else if (dest.extension() == suffix) dest.replace_extension();
                write_file(dest, r);
                std::printf("%-8s %s -> %s (%zu -> %zu)\n", cmd.c_str(), j.relative.generic_string().c_str(), dest.generic_string().c_str(), b.size(), r.size());
                ++done;
            } catch (const std::exception& e) { std::fprintf(stderr, "FAIL %s: %s\n", j.relative.generic_string().c_str(), e.what()); ++failed; }
        }
        std::printf("\n%zu ok, %zu failed\n", done, failed);
        return failed ? 1 : 0;
    } catch (const std::exception& e) { std::fprintf(stderr, "%s\n", e.what()); return 1; }
}
)GCT";

// ================================================================ socket ====
static const char* kTplSocket = R"GCT(// Generated by gcgen: encrypted socket component for "@NAME@".
//
// Compile this header into BOTH programs; they talk through the pipeline defined
// in @NAME@.gc. Pre-shared secret model: both sides are configured with the same
// password / electronic password / seed.
//
//   server:  @NS@::server srv(cfg);  srv.listen(9000);
//            auto conn = srv.accept_connection();          // handshake included
//            auto msg  = conn->wait();                     // block for a message
//            conn->send("reply");
//   client:  auto conn = @NS@::connect(cfg, "127.0.0.1", 9000);
//            auto reply = conn.send_and_wait("hello");
//
// Protocol (all multi-byte fields little endian):
//   C->S  "GCH1" nonceC(16)
//   S->C  "GCH2" nonceS(16) proofS(16)         proofS = MAC("server", nonceC, nonceS)
//   C->S  proofC(16)                           proofC = MAC("client", nonceS, nonceC)
//   session master = SeedMaterial::derive(electronic, nonceC|nonceS|seed, password, rounds)
//   frame: "GCS2" counter(8) len(4) ciphertext tag(16)
//     ciphertext = pipeline(@NAME@) with a per-direction key and the counter as seed
//     tag        = SHAKE256 MAC over header + ciphertext (encrypt-then-MAC)
//   The counter must increase by exactly 1 per frame: replay, reorder and drop are
//   detected. The frame is authenticated before it is decrypted.
//
// Security notes: the pipeline layers are experimental; the handshake, MAC and
// key derivation are SHAKE256 (FIPS 202) constructions written for this component
// and have not been independently reviewed. Sessions are not forward secret
// (a leaked pre-shared secret exposes recorded traffic). Winsock path is untested.
#pragma once
#include "@NAME@_core.hpp"
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>
#if defined(_WIN32)
# include <winsock2.h>
# include <ws2tcpip.h>
# pragma comment(lib, "ws2_32.lib")
#else
# include <arpa/inet.h>
# include <netdb.h>
# include <netinet/in.h>
# include <netinet/tcp.h>
# include <poll.h>
# include <sys/socket.h>
# include <unistd.h>
#endif

namespace @NS@ {
namespace core = @NAME@_core;
using bytes = std::vector<uint8_t>;

struct error : std::runtime_error { using std::runtime_error::runtime_error; };
struct closed_error : error { closed_error() : error("connection closed by peer") {} };
struct handshake_error : error { using error::error; };
struct timeout_error : error { timeout_error() : error("timed out") {} };

struct config {
    std::string password, electronic, seed;     // pre-shared; at least one non-empty
    size_t max_frame = 16u << 20;               // bytes of ciphertext accepted per frame
    int handshake_timeout_ms = 5000;
};

namespace detail {
#if defined(_WIN32)
using sock_t = SOCKET;
inline constexpr sock_t kBad = INVALID_SOCKET;
inline void close_sock(sock_t s) { ::closesocket(s); }
inline int do_poll(pollfd* p, unsigned n, int ms) { return ::WSAPoll(p, n, ms); }
inline void wsa() { static std::once_flag f; std::call_once(f, [] { WSADATA d; ::WSAStartup(MAKEWORD(2, 2), &d); }); }
#else
using sock_t = int;
inline constexpr sock_t kBad = -1;
inline void close_sock(sock_t s) { ::close(s); }
inline int do_poll(pollfd* p, unsigned n, int ms) { return ::poll(p, n, ms); }
inline void wsa() {}
#endif

using clock = std::chrono::steady_clock;
inline int remaining_ms(clock::time_point deadline, bool infinite) {
    if (infinite) return -1;
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - clock::now()).count();
    return ns <= 0 ? 0 : int((ns + 999999) / 1000000);      // round UP: a 1 ms timeout must not become a 0 ms busy-poll
}

// Reads exactly n bytes. timeout_ms < 0 = wait forever. A timeout BEFORE the first
// byte returns false with nothing consumed; once any byte of a unit has been read
// the rest is awaited (otherwise a short timeout would desynchronise the stream).
inline bool read_exact(sock_t s, uint8_t* p, size_t n, int timeout_ms, bool first_may_timeout) {
    size_t got = 0;
    const auto deadline = clock::now() + std::chrono::milliseconds(timeout_ms < 0 ? 0 : timeout_ms);
    while (got < n) {
        const bool may = first_may_timeout && got == 0;
        pollfd pf{}; pf.fd = s; pf.events = POLLIN;
        const int wait = may ? remaining_ms(deadline, timeout_ms < 0) : timeout_ms;   // idle limit per poll
        const int r = do_poll(&pf, 1, wait);
        if (r == 0) { if (may) return false; throw timeout_error(); }
        if (r < 0) throw error("poll failed");
        const auto k = ::recv(s, reinterpret_cast<char*>(p + got), int(n - got), 0);
        if (k == 0) throw closed_error();
        if (k < 0) throw error("recv failed");
        got += size_t(k);
    }
    return true;
}
inline void write_all(sock_t s, const uint8_t* p, size_t n) {
    size_t off = 0;
    while (off < n) {
#if defined(MSG_NOSIGNAL)
        const auto k = ::send(s, reinterpret_cast<const char*>(p + off), int(n - off), MSG_NOSIGNAL);
#else
        const auto k = ::send(s, reinterpret_cast<const char*>(p + off), int(n - off), 0);
#endif
        if (k <= 0) throw error("send failed");
        off += size_t(k);
    }
}
inline void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8 * i)); }
inline void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i)); }

inline void random_bytes(uint8_t* p, size_t n) {
    std::random_device rd;
    for (size_t i = 0; i < n; i += 4) { const uint32_t r = rd(); for (size_t j = 0; j < 4 && i + j < n; ++j) p[i + j] = uint8_t(r >> (8 * j)); }
}

inline void mac(std::span<const uint8_t> key, std::string_view label, const uint8_t* a, size_t an,
                const uint8_t* b, size_t bn, uint8_t* out, size_t outn) {
    genetic_seed::Shake256 h;
    h.absorb_field(std::string_view("gcs/mac/v2"));
    h.absorb_field(key);
    h.absorb_field(label);
    h.absorb_u64(an); h.absorb(a, an);
    h.absorb_u64(bn); h.absorb(b, bn);
    h.squeeze(out, outn);
}
inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0; for (size_t i = 0; i < n; ++i) d |= uint8_t(a[i] ^ b[i]); return d == 0;
}

struct session {
    bytes mac_key;
    bytes enc_key[2];             // 0 = client->server, 1 = server->client
};
inline session derive_session(const config& cfg, const uint8_t* nc, const uint8_t* ns) {
    bytes api(nc, nc + 16); api.insert(api.end(), ns, ns + 16); api.insert(api.end(), cfg.seed.begin(), cfg.seed.end());
    const auto m = genetic_seed::SeedMaterial::derive(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cfg.electronic.data()), cfg.electronic.size()),
        std::span<const uint8_t>(api),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cfg.password.data()), cfg.password.size()),
        64, core::kHandshakeRounds);
    session s;
    s.mac_key = genetic_seed::expand(m.bytes(), "gcs/mac", 0, 32);
    s.enc_key[0] = genetic_seed::expand(m.bytes(), "gcs/enc", 0, 32);
    s.enc_key[1] = genetic_seed::expand(m.bytes(), "gcs/enc", 1, 32);
    return s;
}
} // namespace detail

class connection {
    struct state {
        detail::sock_t fd = detail::kBad;
        detail::session ses;
        int send_dir = 0;                 // direction used for sending (0 client, 1 server)
        size_t max_frame = 0;
        uint64_t send_counter = 0, recv_counter = 0;
        std::mutex send_m, recv_m;
        std::atomic<bool> open{false};
        std::string peer;
        ~state() { if (fd != detail::kBad) detail::close_sock(fd); }
    };
    std::shared_ptr<state> s_;
    explicit connection(std::shared_ptr<state> s) : s_(std::move(s)) {}
    friend class server;
    friend connection connect(const config&, const std::string&, uint16_t, int);
    static core::creds keys(const state& st, int dir, uint64_t counter) {
        core::creds k;
        k.pw = st.ses.enc_key[dir];
        k.ep = {'g', 'c', 's'};
        uint8_t c8[8]; detail::put64(c8, counter);                      // fixed little-endian layout
        k.seed.assign(c8, c8 + 8);
        k.seed.push_back(uint8_t(dir));
        return k;
    }
public:
    connection() = default;
    bool is_open() const { return s_ && s_->open; }
    const std::string& peer() const { static const std::string e; return s_ ? s_->peer : e; }
    void close() { if (s_ && s_->open.exchange(false)) { ::shutdown(s_->fd, 2); } }

    // Encrypt and send one message.
    void send(const uint8_t* data, size_t n) {
        if (!is_open()) throw closed_error();
        if (!data || n == 0) throw error("send: empty message");
        std::lock_guard<std::mutex> g(s_->send_m);
        const uint64_t counter = ++s_->send_counter;
        const bytes ct = core::transform(keys(*s_, s_->send_dir, counter), bytes(data, data + n), true, 1);
        if (ct.size() > s_->max_frame) throw error("send: message exceeds max_frame");
        bytes f(16 + ct.size() + 16);
        std::memcpy(f.data(), "GCS2", 4);
        detail::put64(f.data() + 4, counter);
        detail::put32(f.data() + 12, uint32_t(ct.size()));
        std::memcpy(f.data() + 16, ct.data(), ct.size());
        detail::mac(s_->ses.mac_key, s_->send_dir ? "s2c" : "c2s", f.data(), 16, ct.data(), ct.size(), f.data() + 16 + ct.size(), 16);
        try { detail::write_all(s_->fd, f.data(), f.size()); } catch (...) { s_->open = false; throw; }
    }
    void send(const bytes& v) { send(v.data(), v.size()); }
    void send(std::string_view v) { send(reinterpret_cast<const uint8_t*>(v.data()), v.size()); }

    // receive: wait up to timeout_ms for a message; std::nullopt on timeout.
    // timeout_ms < 0 waits forever. Throws closed_error if the peer hung up and
    // error if a frame fails authentication or arrives out of order.
    std::optional<bytes> receive(int timeout_ms = 0) {
        if (!s_) throw closed_error();
        std::lock_guard<std::mutex> g(s_->recv_m);
        const int dir = 1 - s_->send_dir;
        try {
            uint8_t hdr[16];
            // The caller's timeout applies to the FIRST byte only. Once a frame has started
            // the rest is awaited with a generous idle limit, otherwise a short poll
            // timeout and a slow sender would tear the connection down mid-frame.
            if (!detail::read_exact(s_->fd, hdr, 1, timeout_ms, true)) return std::nullopt;
            detail::read_exact(s_->fd, hdr + 1, 15, 30000, false);
            if (std::memcmp(hdr, "GCS2", 4) != 0) throw error("bad frame magic");
            uint64_t counter = 0; for (int i = 7; i >= 0; --i) counter = (counter << 8) | hdr[4 + i];
            const uint32_t len = uint32_t(hdr[12]) | (uint32_t(hdr[13]) << 8) | (uint32_t(hdr[14]) << 16) | (uint32_t(hdr[15]) << 24);
            if (len > s_->max_frame) throw error("frame exceeds max_frame");
            bytes ct(len); uint8_t tag[16];
            detail::read_exact(s_->fd, ct.data(), len, 30000, false);
            detail::read_exact(s_->fd, tag, 16, 30000, false);
            uint8_t want[16];
            detail::mac(s_->ses.mac_key, dir ? "s2c" : "c2s", hdr, 16, ct.data(), ct.size(), want, 16);
            if (!detail::ct_equal(tag, want, 16)) throw error("frame authentication failed");
            if (counter != s_->recv_counter + 1) throw error("frame out of sequence (replay, reorder or drop)");
            s_->recv_counter = counter;
            return core::transform(keys(*s_, dir, counter), ct, false, 1);
        } catch (const timeout_error&) { s_->open = false; throw;
        } catch (const std::exception&) { s_->open = false; throw; }
    }
    // wait: block until a message arrives.
    bytes wait() { auto m = receive(-1); return std::move(*m); }
    // send, then wait for the peer's reply.
    bytes send_and_wait(const bytes& v, int timeout_ms = -1) {
        send(v);
        auto m = receive(timeout_ms);
        if (!m) throw timeout_error();
        return std::move(*m);
    }
    bytes send_and_wait(std::string_view v, int timeout_ms = -1) {
        send(v);
        auto m = receive(timeout_ms);
        if (!m) throw timeout_error();
        return std::move(*m);
    }
};

namespace detail {
inline void check_config(const config& c) {
    if (c.password.empty() && c.electronic.empty() && c.seed.empty())
        throw error("config: at least one of password / electronic / seed must be set");
}
inline std::string peer_name(sock_t fd) {
    sockaddr_storage ss{}; socklen_t sl = sizeof ss; char host[NI_MAXHOST] = "?", serv[NI_MAXSERV] = "?";
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &sl) == 0)
        ::getnameinfo(reinterpret_cast<sockaddr*>(&ss), sl, host, sizeof host, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV);
    return std::string(host) + ":" + serv;
}
} // namespace detail

class server {
    config cfg_;
    detail::sock_t lfd_ = detail::kBad;
    uint16_t port_ = 0;
public:
    explicit server(config c) : cfg_(std::move(c)) { detail::check_config(cfg_); detail::wsa(); }
    ~server() { stop(); }
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    // listen on a port (0 = pick one; see port()). bind: "" = all interfaces.
    void listen(uint16_t port, const std::string& bind = "", int backlog = 16) {
        addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_PASSIVE;
        addrinfo* ai = nullptr;
        if (::getaddrinfo(bind.empty() ? nullptr : bind.c_str(), std::to_string(port).c_str(), &hints, &ai) != 0 || !ai)
            throw error("listen: cannot resolve bind address");
        lfd_ = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (lfd_ == detail::kBad) { ::freeaddrinfo(ai); throw error("listen: socket failed"); }
        int one = 1; ::setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof one);
        const int rc = ::bind(lfd_, ai->ai_addr, int(ai->ai_addrlen));
        ::freeaddrinfo(ai);
        if (rc != 0 || ::listen(lfd_, backlog) != 0) { detail::close_sock(lfd_); lfd_ = detail::kBad; throw error("listen: bind/listen failed"); }
        sockaddr_storage ss{}; socklen_t sl = sizeof ss;
        ::getsockname(lfd_, reinterpret_cast<sockaddr*>(&ss), &sl);
        port_ = ntohs(ss.ss_family == AF_INET6 ? reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port
                                               : reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    }
    uint16_t port() const { return port_; }
    void stop() { if (lfd_ != detail::kBad) { detail::close_sock(lfd_); lfd_ = detail::kBad; } }

    // accept_connection: wait for a peer, run the handshake, return the secured
    // connection. std::nullopt on timeout. A peer that fails the handshake (wrong
    // secret, not speaking the protocol) throws handshake_error; the server stays usable.
    std::optional<connection> accept_connection(int timeout_ms = -1) {
        if (lfd_ == detail::kBad) throw error("accept_connection: not listening");
        pollfd p{}; p.fd = lfd_; p.events = POLLIN;
        const int r = detail::do_poll(&p, 1, timeout_ms);
        if (r == 0) return std::nullopt;
        if (r < 0) throw error("accept_connection: poll failed");
        const detail::sock_t fd = ::accept(lfd_, nullptr, nullptr);
        if (fd == detail::kBad) throw error("accept_connection: accept failed");
        auto st = std::make_shared<connection::state>();
        st->fd = fd;                                      // closed by ~state on any failure below
        try {
            const int hs = cfg_.handshake_timeout_ms;
            uint8_t h1[20];
            detail::read_exact(fd, h1, 20, hs, false);
            if (std::memcmp(h1, "GCH1", 4) != 0) throw handshake_error("peer did not send a GCH1 hello");
            uint8_t reply[36]; std::memcpy(reply, "GCH2", 4);
            detail::random_bytes(reply + 4, 16);
            const auto ses = detail::derive_session(cfg_, h1 + 4, reply + 4);
            detail::mac(ses.mac_key, "server", h1 + 4, 16, reply + 4, 16, reply + 20, 16);
            detail::write_all(fd, reply, 36);
            uint8_t proof[16], want[16];
            detail::read_exact(fd, proof, 16, hs, false);
            detail::mac(ses.mac_key, "client", reply + 4, 16, h1 + 4, 16, want, 16);
            if (!detail::ct_equal(proof, want, 16)) throw handshake_error("client failed authentication (wrong secret?)");
            st->ses = ses; st->send_dir = 1; st->max_frame = cfg_.max_frame; st->open = true;
            st->peer = detail::peer_name(fd);
        } catch (const handshake_error&) { throw;
        } catch (const std::exception& e) { throw handshake_error(std::string("handshake failed: ") + e.what()); }
        return connection(st);
    }
};

// connect: dial a server and run the client side of the handshake.
inline connection connect(const config& cfg, const std::string& host, uint16_t port, int timeout_ms = 5000) {
    detail::check_config(cfg); detail::wsa();
    addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    addrinfo* ai = nullptr;
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &ai) != 0 || !ai) throw error("connect: cannot resolve " + host);
    detail::sock_t fd = detail::kBad;
    for (addrinfo* a = ai; a; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == detail::kBad) continue;
        if (::connect(fd, a->ai_addr, int(a->ai_addrlen)) == 0) break;
        detail::close_sock(fd); fd = detail::kBad;
    }
    ::freeaddrinfo(ai);
    if (fd == detail::kBad) throw error("connect: cannot reach " + host + ":" + std::to_string(port));
    auto st = std::make_shared<connection::state>();
    st->fd = fd;
    try {
        uint8_t h1[20]; std::memcpy(h1, "GCH1", 4); detail::random_bytes(h1 + 4, 16);
        detail::write_all(fd, h1, 20);
        uint8_t h2[36];
        detail::read_exact(fd, h2, 36, timeout_ms, false);
        if (std::memcmp(h2, "GCH2", 4) != 0) throw handshake_error("server did not answer with GCH2");
        const auto ses = detail::derive_session(cfg, h1 + 4, h2 + 4);
        uint8_t want[16];
        detail::mac(ses.mac_key, "server", h1 + 4, 16, h2 + 4, 16, want, 16);
        if (!detail::ct_equal(want, h2 + 20, 16)) throw handshake_error("server failed authentication (wrong secret?)");
        uint8_t proof[16];
        detail::mac(ses.mac_key, "client", h2 + 4, 16, h1 + 4, 16, proof, 16);
        detail::write_all(fd, proof, 16);
        st->ses = ses; st->send_dir = 0; st->max_frame = cfg.max_frame; st->open = true;
        st->peer = detail::peer_name(fd);
    } catch (const handshake_error&) { throw;
    } catch (const std::exception& e) { throw handshake_error(std::string("handshake failed: ") + e.what()); }
    return connection(st);
}
} // namespace @NS@
)GCT";

static const char* kTplSocketDemo = R"GCT(// Generated by gcgen: two-program demo for the @NAME@ socket component.
//   @NAME@_socket_demo server <port> [--once]     echo server (replies "echo:<msg>")
//   @NAME@_socket_demo client <host> <port> <msg>...
// Secrets come from GC_PASSWORD / GC_ELECTRONIC / GC_SEED.
#include <cstdio>
#include <cstdlib>
#include <string>
#include "@NAME@_socket.hpp"
namespace S = @NS@;
static std::string env(const char* k) { const char* v = std::getenv(k); return v ? v : ""; }
int main(int argc, char** argv) {
    S::config cfg; cfg.password = env("GC_PASSWORD"); cfg.electronic = env("GC_ELECTRONIC"); cfg.seed = env("GC_SEED");
    if (argc < 3) { std::fprintf(stderr, "usage: server <port> [--once] | client <host> <port> <msg>...\n"); return 2; }
    try {
        const std::string mode = argv[1];
        if (mode == "server") {
            S::server srv(cfg); srv.listen(uint16_t(std::atoi(argv[2])));
            std::printf("listening on %u\n", srv.port()); std::fflush(stdout);
            const bool once = argc > 3 && std::string(argv[3]) == "--once";
            for (;;) {
                try {
                    auto conn = srv.accept_connection(30000);
                    if (!conn) { std::fprintf(stderr, "idle timeout\n"); return 1; }
                    std::printf("accepted %s\n", conn->peer().c_str()); std::fflush(stdout);
                    try {
                        for (;;) {
                            auto msg = conn->wait();
                            const std::string s(msg.begin(), msg.end());
                            std::printf("received %zu bytes\n", msg.size()); std::fflush(stdout);
                            if (s == "quit") break;
                            conn->send(std::string("echo:") + s);
                        }
                    } catch (const S::closed_error&) {}
                    if (once) return 0;
                } catch (const S::handshake_error& e) { std::printf("rejected peer: %s\n", e.what()); std::fflush(stdout); if (once) return 3; }
            }
        }
        if (mode == "client" && argc >= 5) {
            auto conn = S::connect(cfg, argv[2], uint16_t(std::atoi(argv[3])));
            for (int i = 4; i < argc; ++i) {
                const std::string m = argv[i];
                if (m == "quit") { conn.send(m); break; }
                const auto r = conn.send_and_wait(m, 10000);
                std::printf("reply %zu bytes: %.40s\n", r.size(), std::string(r.begin(), r.end()).c_str());
            }
            return 0;
        }
        std::fprintf(stderr, "bad arguments\n"); return 2;
    } catch (const std::exception& e) { std::fprintf(stderr, "error: %s\n", e.what()); return 1; }
}
)GCT";

#endif
