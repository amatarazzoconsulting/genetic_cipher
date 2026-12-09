## First, two corrections that change the design

**1. `add_transform()` is the wrong hook for compression.** In your v6.3, custom transforms run *after* `encrypt_ops` on encrypt and *before* the inverse pipeline on decrypt. Compressing already-encrypted bytes yields ratio ≈ 1.0. A compression `pre_op` must run **before** the crypto pipeline.

**2. Compression is structural, not bijective.** It changes element count, so it cannot run inside a bulk window — `end_bulk()` would write the stale `m_bulk` vector back over the compressed nodes. It needs the same treatment `StealthGrowth` gets.

So there are two paths below: a **zero-patch** `pre_op`/`post_op` pair, and a **two-line patch** that adds a generic structural-transform category so `Compression<>` can sit first in the pack.

**On your repos:** I have not read `data_compression` or `predictor`. I won't invent their signatures. The plugin defines narrow adapter slots with `// BIND:` markers, and ships **complete self-contained fallbacks** (LZW, RLE, delta+zig-zag predictor, CRC32, gzip framing) so it works with no external dependency, per your embedded-completeness requirement.

---

## `gc_compression.hpp` — the plugin

```cpp
// gc_compression.hpp — compression transform extension for genetic_cipher.
// Self-contained: no external dependency required. Third-party engines bind
// through the adapter slots marked BIND.
#pragma once
#include "genetic_cipher.hpp"
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>
#include <string>

namespace genetic_cipher { namespace compress {

// ---------------------------------------------------------------- category --
enum class data_class_t : uint8_t {
    text = 0, graphics, photographic, cgi_render, office_doc,
    video, audio, numeric_series, already_compressed, generic_binary
};
enum class codec_id_t : uint8_t { store = 0, rle = 1, lzw = 2, external = 3, gzip = 4 };

inline const char* class_name(data_class_t c) {
    switch (c) {
    case data_class_t::text: return "text";
    case data_class_t::graphics: return "graphics";
    case data_class_t::photographic: return "photographic";
    case data_class_t::cgi_render: return "cgi_render";
    case data_class_t::office_doc: return "office_doc";
    case data_class_t::video: return "video";
    case data_class_t::audio: return "audio";
    case data_class_t::numeric_series: return "numeric_series";
    case data_class_t::already_compressed: return "already_compressed";
    default: return "generic_binary";
    }
}

// -------------------------------------------------------------- recognition --
// Heuristic only. Misclassification costs ratio, never correctness: the frame
// records the codec actually used, so the inverse never guesses.
inline data_class_t sniff(const uint8_t* d, size_t n) {
    auto at = [&](size_t i) -> int { return i < n ? int(d[i]) : -1; };
    auto sig = [&](size_t off, const char* s) {
        size_t k = std::strlen(s);
        if (off + k > n) return false;
        return std::memcmp(d + off, s, k) == 0;
    };
    if (n >= 4) {
        if (at(0)==0x1f && at(1)==0x8b) return data_class_t::already_compressed;
        if (sig(0,"BZh") || sig(0,"\xFD" "7zXZ") || sig(0,"7z\xBC\xAF"))
            return data_class_t::already_compressed;
        if (at(0)==0x28 && at(1)==0xB5 && at(2)==0x2F && at(3)==0xFD)
            return data_class_t::already_compressed;
        if (at(0)==0x04 && at(1)==0x22 && at(2)==0x4D && at(3)==0x18)
            return data_class_t::already_compressed;
        if (at(0)==0x78 && (at(1)==0x01||at(1)==0x9C||at(1)==0xDA))
            return data_class_t::already_compressed;
        if (sig(0,"PK\x03\x04")) return data_class_t::office_doc;
        if (sig(0,"\x89PNG"))    return data_class_t::graphics;
        if (at(0)==0xFF && at(1)==0xD8 && at(2)==0xFF) return data_class_t::photographic;
        if (sig(0,"GIF8"))       return data_class_t::graphics;
        if (sig(0,"BM"))         return data_class_t::graphics;
        if (sig(0,"II\x2A\x00") || sig(0,"MM\x00\x2A")) return data_class_t::photographic;
        if (sig(0,"RIFF") && sig(8,"WEBP")) return data_class_t::photographic;
        if (sig(0,"RIFF") && sig(8,"WAVE")) return data_class_t::audio;
        if (sig(0,"fLaC") || sig(0,"OggS") || sig(0,"ID3")) return data_class_t::audio;
        if (sig(4,"ftyp"))       return data_class_t::video;
        if (sig(0,"%PDF"))       return data_class_t::office_doc;
        if (sig(0,"\x7F" "ELF") || sig(0,"MZ")) return data_class_t::generic_binary;
    }
    if (n < 32) return data_class_t::generic_binary;

    // Text: printable ratio over a bounded probe.
    const size_t probe = n < 8192 ? n : 8192;
    size_t printable = 0, zeros = 0;
    std::array<bool,256> seen{};
    for (size_t i = 0; i < probe; ++i) {
        const uint8_t c = d[i];
        seen[c] = true;
        if (c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127)) ++printable;
        if (c == 0) ++zeros;
    }
    size_t distinct = 0; for (bool b : seen) if (b) ++distinct;
    if (printable * 100 >= probe * 95) return data_class_t::text;

    // Numeric series: high bytes at a fixed stride are near-constant.
    for (size_t stride : {size_t(4), size_t(8), size_t(2)}) {
        if (probe < stride * 16) continue;
        size_t hi_zero = 0, count = 0;
        for (size_t i = stride - 1; i < probe; i += stride) { ++count; if (d[i] == 0) ++hi_zero; }
        if (count && hi_zero * 100 >= count * 85) return data_class_t::numeric_series;
    }
    if (zeros * 100 >= probe * 30 && distinct <= 64) return data_class_t::cgi_render;
    if (distinct <= 32) return data_class_t::graphics;
    if (distinct >= 240) return data_class_t::photographic;
    return data_class_t::generic_binary;
}

// ------------------------------------------------------------------- crc32 --
inline uint32_t crc32(const uint8_t* d, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= d[i];
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

// ------------------------------------------------------------- bit streams --
class bit_writer_t {
    std::vector<uint8_t>& out_; uint32_t acc_ = 0; unsigned n_ = 0;
public:
    explicit bit_writer_t(std::vector<uint8_t>& o) : out_(o) {}
    void write(uint32_t v, unsigned bits) {
        acc_ = (acc_ << bits) | (v & ((1u << bits) - 1u)); n_ += bits;
        while (n_ >= 8) { n_ -= 8; out_.push_back(uint8_t((acc_ >> n_) & 0xFF)); }
    }
    void flush() { if (n_) { out_.push_back(uint8_t((acc_ << (8 - n_)) & 0xFF)); n_ = 0; acc_ = 0; } }
};
class bit_reader_t {
    const uint8_t* d_; size_t n_, pos_ = 0; uint32_t acc_ = 0; unsigned nb_ = 0;
public:
    bit_reader_t(const uint8_t* d, size_t n) : d_(d), n_(n) {}
    bool read(unsigned bits, uint32_t& v) {
        while (nb_ < bits) { if (pos_ >= n_) return false; acc_ = (acc_ << 8) | d_[pos_++]; nb_ += 8; }
        nb_ -= bits; v = (acc_ >> nb_) & ((1u << bits) - 1u); return true;
    }
};

// ---------------------------------------------------------- store / rle -----
struct store_codec {
    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) { return std::vector<uint8_t>(d, d + n); }
    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t) { return std::vector<uint8_t>(d, d + n); }
};

struct rle_codec {   // PackBits-style: control byte, then literal run or repeat
    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) {
        std::vector<uint8_t> out; size_t i = 0;
        while (i < n) {
            size_t run = 1;
            while (i + run < n && d[i + run] == d[i] && run < 130) ++run;
            if (run >= 3) { out.push_back(uint8_t(0x80 | (run - 3))); out.push_back(d[i]); i += run; continue; }
            size_t lit = i;
            while (lit < n && lit - i < 128) {
                if (lit + 2 < n && d[lit] == d[lit+1] && d[lit+1] == d[lit+2]) break;
                ++lit;
            }
            out.push_back(uint8_t(lit - i - 1));
            out.insert(out.end(), d + i, d + lit);
            i = lit;
        }
        return out;
    }
    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect) {
        std::vector<uint8_t> out; out.reserve(expect); size_t i = 0;
        while (i < n) {
            const uint8_t c = d[i++];
            if (c & 0x80) {
                const size_t run = size_t(c & 0x7F) + 3;
                if (i >= n) throw std::runtime_error("rle: truncated repeat");
                out.insert(out.end(), run, d[i++]);
            } else {
                const size_t lit = size_t(c) + 1;
                if (i + lit > n) throw std::runtime_error("rle: truncated literal");
                out.insert(out.end(), d + i, d + i + lit); i += lit;
            }
        }
        if (out.size() != expect) throw std::runtime_error("rle: size mismatch");
        return out;
    }
};

// -------------------------------------------------------------------- lzw ---
// Fixed 12-bit codes, 4096-entry dictionary, CLEAR=256 / EOD=257, first free
// 258. Fixed width is chosen over variable 9..16 because the width-bump
// handshake is the classic source of encoder/decoder desynchronisation; this
// form is straightforward to audit. Extend later if ratio demands it.
struct lzw_codec {
    static constexpr uint32_t CLEAR = 256, EOD = 257, FIRST = 258, MAXC = 4096;
    static constexpr uint32_t NONE = 0xFFFFFFFFu;

    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) {
        std::vector<uint8_t> out; bit_writer_t bw(out);
        std::unordered_map<uint32_t, uint16_t> dict;
        dict.reserve(MAXC);
        uint32_t next = FIRST;
        bw.write(CLEAR, 12);
        if (n == 0) { bw.write(EOD, 12); bw.flush(); return out; }
        uint32_t w = d[0];
        for (size_t i = 1; i < n; ++i) {
            const uint32_t key = (w << 8) | d[i];
            auto it = dict.find(key);
            if (it != dict.end()) { w = it->second; continue; }
            bw.write(w, 12);
            if (next < MAXC) { dict.emplace(key, uint16_t(next++)); }
            else { bw.write(CLEAR, 12); dict.clear(); next = FIRST; }
            w = d[i];
        }
        bw.write(w, 12);
        bw.write(EOD, 12);
        bw.flush();
        return out;
    }

    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect) {
        struct entry_t { uint32_t prefix = NONE; uint8_t suffix = 0; };
        std::vector<entry_t> tab;
        uint32_t next = FIRST;
        auto reset = [&] {
            tab.assign(MAXC, entry_t{});
            for (uint32_t i = 0; i < 256; ++i) tab[i].suffix = uint8_t(i);
            next = FIRST;
        };
        reset();
        auto expand = [&](uint32_t code, std::vector<uint8_t>& out) -> uint8_t {
            std::vector<uint8_t> tmp; uint8_t first = 0; uint32_t c = code;
            while (c != NONE) {
                if (c >= tab.size()) throw std::runtime_error("lzw: bad code");
                tmp.push_back(tab[c].suffix); first = tab[c].suffix; c = tab[c].prefix;
            }
            out.insert(out.end(), tmp.rbegin(), tmp.rend());
            return first;
        };
        std::vector<uint8_t> out; out.reserve(expect);
        bit_reader_t br(d, n);
        int64_t prev = -1; uint32_t code = 0;
        while (br.read(12, code)) {
            if (code == EOD) break;
            if (code == CLEAR) { reset(); prev = -1; continue; }
            std::vector<uint8_t> bytes; uint8_t first = 0;
            if (code == next && prev >= 0) {                 // KwKwK
                std::vector<uint8_t> p;
                const uint8_t pf = expand(uint32_t(prev), p);
                bytes = p; bytes.push_back(pf); first = pf;
            } else if (code < next) {
                first = expand(code, bytes);
            } else {
                throw std::runtime_error("lzw: code out of range");
            }
            out.insert(out.end(), bytes.begin(), bytes.end());
            if (prev >= 0 && next < MAXC) {
                tab[next].prefix = uint32_t(prev); tab[next].suffix = first; ++next;
            }
            prev = int64_t(code);
        }
        if (out.size() != expect) throw std::runtime_error("lzw: size mismatch");
        return out;
    }
};

// ------------------------------------------------------- gzip framing -------
// Complete, dependency-free gzip envelope. The DEFLATE engine is the BIND slot;
// the fallback emits stored blocks (BTYPE=00), which is valid gzip at ratio 1.0.
struct gzip_codec {
    static void put32(std::vector<uint8_t>& o, uint32_t v) {
        for (int i = 0; i < 4; ++i) o.push_back(uint8_t(v >> (8 * i)));
    }
    // BIND: replace the body of deflate_raw() with your data_compression
    // raw-deflate encoder. Signature needed:
    //   std::vector<uint8_t> deflate_raw(const uint8_t*, size_t);
    static std::vector<uint8_t> deflate_raw(const uint8_t* d, size_t n) {
        std::vector<uint8_t> o; size_t i = 0;
        do {
            const size_t chunk = std::min<size_t>(65535, n - i);
            const bool last = (i + chunk >= n);
            o.push_back(uint8_t(last ? 1 : 0));                 // BFINAL, BTYPE=00
            o.push_back(uint8_t(chunk & 0xFF)); o.push_back(uint8_t(chunk >> 8));
            const uint16_t nl = uint16_t(~uint16_t(chunk));
            o.push_back(uint8_t(nl & 0xFF)); o.push_back(uint8_t(nl >> 8));
            o.insert(o.end(), d + i, d + i + chunk);
            i += chunk;
        } while (i < n);
        return o;
    }
    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) {
        std::vector<uint8_t> o{0x1f,0x8b,0x08,0x00,0,0,0,0,0x00,0xff};
        auto body = deflate_raw(d, n);
        o.insert(o.end(), body.begin(), body.end());
        put32(o, crc32(d, n)); put32(o, uint32_t(n));
        return o;
    }
    // BIND: inflate_raw() -> your data_compression inflate. Stored-block
    // fallback below decodes what encode() produces.
    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect) {
        if (n < 18 || d[0] != 0x1f || d[1] != 0x8b)
            throw std::runtime_error("gzip: bad header");
        std::vector<uint8_t> out; out.reserve(expect);
        size_t i = 10;
        for (;;) {
            if (i + 5 > n) throw std::runtime_error("gzip: truncated block");
            const uint8_t hdr = d[i++];
            if ((hdr & 0x06) != 0) throw std::runtime_error("gzip: bind inflate for BTYPE!=00");
            const uint16_t len = uint16_t(d[i]) | (uint16_t(d[i+1]) << 8); i += 4;
            if (i + len > n) throw std::runtime_error("gzip: truncated stored block");
            out.insert(out.end(), d + i, d + i + len); i += len;
            if (hdr & 1) break;
        }
        if (out.size() != expect) throw std::runtime_error("gzip: size mismatch");
        if (crc32(out.data(), out.size()) !=
            (uint32_t(d[n-8]) | (uint32_t(d[n-7])<<8) | (uint32_t(d[n-6])<<16) | (uint32_t(d[n-5])<<24)))
            throw std::runtime_error("gzip: crc mismatch");
        return out;
    }
};

// -------------------------------------------------------------- predictor ---
// Block-stream numeric predictor. Per-lane modular delta then zig-zag, which
// concentrates residuals near zero for the entropy stage. Bijective by
// construction: delta mod 2^w with a carried predecessor, and zig-zag is a
// bijection on [0, 2^w).
//
// BIND: swap predict()/unpredict() bodies for your predictor repo. Needed:
//   void forward(uint8_t* bytes, size_t n, unsigned width_bits, size_t lanes);
//   void inverse(uint8_t* bytes, size_t n, unsigned width_bits, size_t lanes);
struct predictor_t {
    static uint64_t mask(unsigned w) { return width_mask(w); }
    static uint64_t get_s(const uint8_t* p, unsigned bytes) {
        uint64_t v = 0; for (unsigned i = 0; i < bytes; ++i) v |= uint64_t(p[i]) << (8*i); return v;
    }
    static void put_s(uint8_t* p, unsigned bytes, uint64_t v) {
        for (unsigned i = 0; i < bytes; ++i) p[i] = uint8_t((v >> (8*i)) & 0xFF);
    }
    static uint64_t zz_enc(uint64_t d, unsigned w) {
        const uint64_t m = mask(w);
        if (d & (uint64_t(1) << (w - 1))) { const uint64_t mag = (~d + 1) & m; return (2*mag - 1) & m; }
        return (2*d) & m;
    }
    static uint64_t zz_dec(uint64_t z, unsigned w) {
        const uint64_t m = mask(w); z &= m;
        if (z & 1) { const uint64_t mag = ((z >> 1) + 1) & m; return (~mag + 1) & m; }
        return (z >> 1) & m;
    }
    static bool aligned(size_t n, unsigned w, size_t lanes) {
        const size_t unit = (w / 8) * lanes;
        return unit && n % unit == 0;
    }
    static void predict(uint8_t* d, size_t n, unsigned w, size_t lanes) {
        if (!aligned(n, w, lanes)) return;
        const unsigned bytes = w / 8; const size_t ns = n / bytes; const uint64_t m = mask(w);
        for (size_t lane = 0; lane < lanes; ++lane) {
            uint64_t prev = 0;
            for (size_t j = lane; j < ns; j += lanes) {
                const uint64_t x = get_s(d + j*bytes, bytes);
                put_s(d + j*bytes, bytes, zz_enc((x - prev) & m, w));
                prev = x;
            }
        }
    }
    static void unpredict(uint8_t* d, size_t n, unsigned w, size_t lanes) {
        if (!aligned(n, w, lanes)) return;
        const unsigned bytes = w / 8; const size_t ns = n / bytes; const uint64_t m = mask(w);
        for (size_t lane = 0; lane < lanes; ++lane) {
            uint64_t prev = 0;
            for (size_t j = lane; j < ns; j += lanes) {
                const uint64_t x = (prev + zz_dec(get_s(d + j*bytes, bytes), w)) & m;
                put_s(d + j*bytes, bytes, x);
                prev = x;
            }
        }
    }
};

// ---------------------------------------------------------- external slot ---
// BIND: specialise this for your data_compression entry point, e.g.
//   struct my_codec {
//     static std::vector<uint8_t> encode(const uint8_t* d, size_t n)
//       { return dc::compress(d, n); }
//     static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect)
//       { return dc::decompress(d, n, expect); }
//   };
// then use compression_policy_t{ .forced = codec_id_t::external } with
// external_codec_t = my_codec via the template parameter below.
struct external_codec_t {
    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) {
        return lzw_codec::encode(d, n);           // fallback until bound
    }
    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect) {
        return lzw_codec::decode(d, n, expect);
    }
};

// ----------------------------------------------------------------- policy ---
template<class External = external_codec_t>
struct compression_policy_t {
    bool     auto_classify = true;
    codec_id_t forced      = codec_id_t::lzw;
    bool     use_predictor = true;
    unsigned predictor_width = 32;   // 8 / 16 / 32 / 64
    size_t   predictor_lanes = 1;

    codec_id_t select(data_class_t c) const {
        if (!auto_classify) return forced;
        switch (c) {
        case data_class_t::already_compressed: return codec_id_t::store;
        case data_class_t::photographic:
        case data_class_t::video:
        case data_class_t::audio:              return codec_id_t::store;
        case data_class_t::graphics:
        case data_class_t::cgi_render:         return codec_id_t::rle;
        case data_class_t::numeric_series:     return codec_id_t::external;
        default:                               return codec_id_t::lzw;
        }
    }
    bool predictor_applies(data_class_t c) const {
        return use_predictor && (c == data_class_t::numeric_series || !auto_classify);
    }
};

// ---------------------------------------------------- segment serialisation --
// Same layout StealthGrowth uses, so tags, per-node widths and padding survive.
inline void put32(std::vector<uint8_t>& o, uint32_t v) { for (int i=0;i<4;++i) o.push_back(uint8_t(v>>(8*i))); }
inline void put64(std::vector<uint8_t>& o, uint64_t v) { for (int i=0;i<8;++i) o.push_back(uint8_t(v>>(8*i))); }

inline std::vector<uint8_t> serialize_segments(const container_t& c) {
    const auto segs = c.snapshot_segments();
    std::vector<uint8_t> o;
    o.push_back(uint8_t(c.global_mode()));
    put32(o, uint32_t(segs.size()));
    for (const auto& s : segs) {
        o.push_back(uint8_t(s.mode));
        put64(o, s.element_count);
        put64(o, s.bytes.size());
        put32(o, uint32_t(s.tag.size()));
        o.insert(o.end(), s.tag.begin(), s.tag.end());
        o.insert(o.end(), s.bytes.begin(), s.bytes.end());
    }
    return o;
}

inline void restore_from_bytes(container_t& c, const std::vector<uint8_t>& b) {
    size_t p = 0;
    auto need = [&](size_t k) { if (p + k > b.size()) throw std::runtime_error("compress: truncated payload"); };
    auto t8  = [&] { need(1); return b[p++]; };
    auto t32 = [&] { need(4); uint32_t v=0; for(int i=0;i<4;++i) v |= uint32_t(b[p++])<<(8*i); return v; };
    auto t64 = [&] { need(8); uint64_t v=0; for(int i=0;i<8;++i) v |= uint64_t(b[p++])<<(8*i); return v; };
    const BitMode mode = BitMode(t8());
    if (!is_valid_bit_width(bit_mode_to_size(mode))) throw std::runtime_error("compress: bad mode");
    const uint32_t count = t32();
    std::vector<container_t::segment_snapshot> segs; segs.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        container_t::segment_snapshot s;
        s.mode = BitMode(t8());
        s.element_count = size_t(t64());
        const uint64_t nb = t64();
        const uint32_t tl = t32();
        need(tl + size_t(nb));
        s.tag.assign(reinterpret_cast<const char*>(b.data() + p), tl); p += tl;
        s.bytes.assign(b.begin() + std::ptrdiff_t(p), b.begin() + std::ptrdiff_t(p + nb)); p += size_t(nb);
        segs.push_back(std::move(s));
    }
    if (p != b.size()) throw std::runtime_error("compress: trailing payload");
    c.restore_segments(segs, mode);
}

// ------------------------------------------------------------------ frame ---
// "GCC1" | ver u8 | class u8 | codec u8 | flags u8 | pred_width u8 |
// lanes u32 | raw_size u64 | comp_size u64 | crc32 u32 | compressed bytes
inline constexpr size_t frame_header_size = 4 + 1 + 1 + 1 + 1 + 1 + 4 + 8 + 8 + 4;

// --------------------------------------------------------------- transform --
template<class Policy = compression_policy_t<>>
class compression_transform_t : public ShapeTransform {
    Policy pol_;
public:
    explicit compression_transform_t(Policy p = Policy{}) : pol_(std::move(p)) {}
    std::string name() const override { return "CompressionTransform"; }

    void transform(container_t& data, ShapeContext&) override {
        auto raw = serialize_segments(data);
        const data_class_t cls = sniff(raw.data(), raw.size());
        const codec_id_t codec = pol_.select(cls);
        const bool predicted = pol_.predictor_applies(cls) &&
            predictor_t::aligned(raw.size(), pol_.predictor_width, pol_.predictor_lanes);
        const uint32_t check = crc32(raw.data(), raw.size());
        if (predicted) predictor_t::predict(raw.data(), raw.size(),
                                           pol_.predictor_width, pol_.predictor_lanes);
        std::vector<uint8_t> body;
        switch (codec) {
        case codec_id_t::store:    body = store_codec::encode(raw.data(), raw.size()); break;
        case codec_id_t::rle:      body = rle_codec::encode(raw.data(), raw.size()); break;
        case codec_id_t::gzip:     body = gzip_codec::encode(raw.data(), raw.size()); break;
        case codec_id_t::external: body = Policy::external_encode(raw.data(), raw.size()); break;
        default:                   body = lzw_codec::encode(raw.data(), raw.size()); break;
        }
        std::vector<uint8_t> frame{'G','C','C','1', 1, uint8_t(cls), uint8_t(codec),
                                   uint8_t(predicted ? 1 : 0), uint8_t(pol_.predictor_width)};
        put32(frame, uint32_t(pol_.predictor_lanes));
        put64(frame, raw.size());
        put64(frame, body.size());
        put32(frame, check);
        frame.insert(frame.end(), body.begin(), body.end());

        container_t packed(4096, BitMode::BYTE);
        packed.append_bytes(frame.data(), frame.size());
        data = std::move(packed);
    }

    void inverse_transform(container_t& data, ShapeContext&) override {
        const auto f = data.to_bytes();
        if (f.size() < frame_header_size || std::memcmp(f.data(), "GCC1", 4) != 0 || f[4] != 1)
            throw std::runtime_error("compress: invalid frame");
        size_t p = 5;
        const auto codec = codec_id_t(f[p+1]);
        const bool predicted = f[p+2] != 0;
        const unsigned pw = f[p+3];
        p += 4;
        uint32_t lanes = 0; for (int i=0;i<4;++i) lanes |= uint32_t(f[p++]) << (8*i);
        uint64_t raw_size = 0; for (int i=0;i<8;++i) raw_size |= uint64_t(f[p++]) << (8*i);
        uint64_t comp_size = 0; for (int i=0;i<8;++i) comp_size |= uint64_t(f[p++]) << (8*i);
        uint32_t check = 0; for (int i=0;i<4;++i) check |= uint32_t(f[p++]) << (8*i);
        if (comp_size != f.size() - p) throw std::runtime_error("compress: frame length mismatch");
        if (raw_size > std::numeric_limits<size_t>::max()) throw std::runtime_error("compress: too large");

        std::vector<uint8_t> raw;
        const uint8_t* body = f.data() + p;
        const size_t expect = size_t(raw_size);
        switch (codec) {
        case codec_id_t::store:    raw = store_codec::decode(body, size_t(comp_size), expect); break;
        case codec_id_t::rle:      raw = rle_codec::decode(body, size_t(comp_size), expect); break;
        case codec_id_t::gzip:     raw = gzip_codec::decode(body, size_t(comp_size), expect); break;
        case codec_id_t::external: raw = Policy::external_decode(body, size_t(comp_size), expect); break;
        default:                   raw = lzw_codec::decode(body, size_t(comp_size), expect); break;
        }
        if (predicted) predictor_t::unpredict(raw.data(), raw.size(), pw, lanes);
        if (crc32(raw.data(), raw.size()) != check)
            throw std::runtime_error("compress: integrity check failed");
        restore_from_bytes(data, raw);
    }
};

// ------------------------------------------------------- pre_op / post_op ---
// Zero-patch path. Call pre_op BEFORE encrypt_container and post_op AFTER
// decrypt_container. This is the correct order for compression.
template<class Policy = compression_policy_t<>>
inline void pre_op(container_t& target, Policy p = Policy{}) {
    compression_transform_t<Policy> t(std::move(p));
    CryptographicPRNG unused;
    DistributionParams dp;
    ShapeContext ctx(unused, dp, target.element_count(), target.global_mode());
    t.transform(target, ctx);
}
template<class Policy = compression_policy_t<>>
inline void post_op(container_t& target, Policy p = Policy{}) {
    compression_transform_t<Policy> t(std::move(p));
    CryptographicPRNG unused;
    DistributionParams dp;
    ShapeContext ctx(unused, dp, target.element_count(), target.global_mode());
    t.inverse_transform(target, ctx);
}

// ------------------------------------------------------- file bundle --------
// Internal directory inside the container payload, built through append_bytes
// and insert_bytes. Layout: u32 count, then per entry
// (u32 name_len, name, u64 size, bytes).
class bundle_t {
public:
    struct entry_t { std::string name; std::vector<uint8_t> bytes; };
private:
    std::vector<entry_t> entries_;
public:
    void add_memory(const std::string& name, const uint8_t* d, size_t n) {
        entries_.push_back({name, std::vector<uint8_t>(d, d + n)});
    }
    void add_file(const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) throw std::runtime_error("bundle: cannot open " + path);
        std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        entries_.push_back({fs::path(path).filename().string(), std::move(b)});
    }
    size_t size() const { return entries_.size(); }

    void build(container_t& target) const {
        std::vector<uint8_t> o;
        put32(o, uint32_t(entries_.size()));
        for (const auto& e : entries_) {
            put32(o, uint32_t(e.name.size()));
            o.insert(o.end(), e.name.begin(), e.name.end());
            put64(o, e.bytes.size());
            o.insert(o.end(), e.bytes.begin(), e.bytes.end());
        }
        target.append_bytes(o.data(), o.size());
    }
    // Inject a memory blob at a byte offset. Requires whole-element alignment
    // for the container's width (always true for BYTE).
    void insert_memory(container_t& target, size_t byte_offset,
                       const std::string& name, const uint8_t* d, size_t n) {
        std::vector<uint8_t> rec;
        put32(rec, uint32_t(name.size()));
        rec.insert(rec.end(), name.begin(), name.end());
        put64(rec, n);
        rec.insert(rec.end(), d, d + n);
        target.insert_bytes(byte_offset, rec.data(), rec.size(), name);
    }
    static std::vector<entry_t> parse(const container_t& c) {
        const auto b = c.to_bytes();
        size_t p = 0;
        auto need = [&](size_t k) { if (p + k > b.size()) throw std::runtime_error("bundle: truncated"); };
        auto t32 = [&] { need(4); uint32_t v=0; for(int i=0;i<4;++i) v |= uint32_t(b[p++])<<(8*i); return v; };
        auto t64 = [&] { need(8); uint64_t v=0; for(int i=0;i<8;++i) v |= uint64_t(b[p++])<<(8*i); return v; };
        const uint32_t count = t32();
        std::vector<entry_t> out; out.reserve(count);
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t nl = t32(); need(nl);
            entry_t e;
            e.name.assign(reinterpret_cast<const char*>(b.data() + p), nl); p += nl;
            const uint64_t nb = t64(); need(size_t(nb));
            e.bytes.assign(b.begin() + std::ptrdiff_t(p), b.begin() + std::ptrdiff_t(p + nb));
            p += size_t(nb);
            out.push_back(std::move(e));
        }
        return out;
    }
};

}} // namespace genetic_cipher::compress
```

---

## The two-line header patch (generic structural category)

Add next to `stealth_growth_traits` in `genetic_cipher.hpp`:

```cpp
// Customization point: structural transforms change element count and must run
// outside a bulk window and outside the mode-XOR wrapper.
template<typename T> struct structural_transform_traits { static constexpr bool is = false; };
```

Then in **both** `run_forward` and `run_inverse`, insert a branch after the `StealthGrowth` case:

```cpp
} else if constexpr (structural_transform_traits<T>::is) {
    m_prng.reseed(op_token(Index));
    apply_operation<T>(data);
```

Dispatch needs no change — `Compression<>` derives from `ShapeTransform`, so the existing `is_base_of_v<ShapeTransform, T>` branch already routes it. Back in the plugin, add the tag and specialise:

```cpp
namespace genetic_cipher {
template<class Policy = compress::compression_policy_t<>>
struct Compression : compress::compression_transform_t<Policy> {
    using base = compress::compression_transform_t<Policy>;
    explicit Compression(Policy p = Policy{}) : base(std::move(p)) {}
};
template<class P> struct structural_transform_traits<Compression<P>> : std::true_type {};
}
```

---

## Examples

### 01 — `pre_op` compression, zero header patch

```cpp
// ex01.cpp — compress BEFORE encrypt, decompress AFTER decrypt.
#include "gc_compression.hpp"
#include <cstdio>
namespace gc = genetic_cipher;

using cipher = gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Diffuse<>, gc::Mix<>>;

int main() {
    std::string text;
    for (int i = 0; i < 40; ++i)
        text += "The Time Traveller was expounding a recondite matter to us. ";

    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    const auto original = c.to_bytes();
    const size_t plain_bytes = original.size();

    gc::compress::pre_op(c);                       // <-- compression pre_op
    const size_t packed_bytes = c.total_bytes();

    cipher enc; enc.set_password("pw"); enc.set_electronic_password("ep");
    enc.encrypt_container(c);
    const size_t cipher_bytes = c.total_bytes();
    enc.decrypt_container(c);

    gc::compress::post_op(c);                      // <-- matching post_op
    const bool ok = (c.to_bytes() == original);
    std::printf("01 pre_op  %zu -> %zu -> %zu B  ratio %.2f  %s\n",
                plain_bytes, packed_bytes, cipher_bytes,
                double(packed_bytes) / double(plain_bytes), ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

### 02 — `Compression<>` as the first stage in the pack *(needs the patch)*

```cpp
// ex02.cpp — auto-classification selects the codec; inverse order is automatic.
#include "gc_compression.hpp"
#include <cstdio>
namespace gc = genetic_cipher;

using policy = gc::compress::compression_policy_t<>;   // auto_classify = true

using cipher = gc::GeneticCipher<gc::BitMode::BYTE,
    gc::Compression<policy>,        // FIRST: undone LAST on decrypt
    gc::Scatter<>,
    gc::HashChainMixer<>,
    gc::Diffuse<>>;

int main() {
    std::string text(6000, 'x');
    for (size_t i = 0; i < text.size(); i += 7) text[i] = char('a' + (i % 26));

    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    const auto original = c.to_bytes();

    cipher x; x.set_password("pw"); x.set_electronic_password("ep");
    x.encrypt_container(c);
    const size_t ct = c.total_bytes();
    x.decrypt_container(c);

    const bool ok = (c.to_bytes() == original);
    std::printf("02 tag     %zu -> %zu B  %s\n", original.size(), ct, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

### 03 — predictor → LZW on a numerical series

```cpp
// ex03.cpp — block-stream predictor prepares residuals for the LZW window.
#include "gc_compression.hpp"
#include <cstdio>
namespace gc = genetic_cipher;

struct numeric_policy : gc::compress::compression_policy_t<> {
    numeric_policy() {
        auto_classify = false;
        forced = gc::compress::codec_id_t::lzw;
        use_predictor = true;
        predictor_width = 32;
        predictor_lanes = 1;
    }
};

int main() {
    std::vector<uint8_t> series;
    for (uint32_t i = 0; i < 4096; ++i) {
        const uint32_t v = 100000u + i * 3u + (i % 5);      // smooth, correlated
        for (int b = 0; b < 4; ++b) series.push_back(uint8_t(v >> (8 * b)));
    }
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(series.data(), series.size());
    const auto original = c.to_bytes();

    gc::compress::pre_op(c, numeric_policy{});
    const size_t packed = c.total_bytes();

    gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Mix<>> x;
    x.set_password("pw"); x.set_electronic_password("ep");
    x.encrypt_container(c); x.decrypt_container(c);
    gc::compress::post_op(c, numeric_policy{});

    const bool ok = (c.to_bytes() == original);
    std::printf("03 pred+lzw %zu -> %zu B  ratio %.3f  %s\n",
                original.size(), packed, double(packed)/double(original.size()),
                ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
```

### 04 — binding your `data_compression` engine

```cpp
// ex04.cpp — the only file that changes when you bind your library.
#include "gc_compression.hpp"
// #include "data_compression/include/dc.hpp"     <-- your header
namespace gc = genetic_cipher;

struct dc_codec {
    static std::vector<uint8_t> encode(const uint8_t* d, size_t n) {
        // BIND: return dc::compress(d, n);
        return gc::compress::lzw_codec::encode(d, n);
    }
    static std::vector<uint8_t> decode(const uint8_t* d, size_t n, size_t expect) {
        // BIND: return dc::decompress(d, n, expect);
        return gc::compress::lzw_codec::decode(d, n, expect);
    }
};

struct dc_policy : gc::compress::compression_policy_t<dc_codec> {
    dc_policy() { auto_classify = false; forced = gc::compress::codec_id_t::external;
                  use_predictor = false; }
    static std::vector<uint8_t> external_encode(const uint8_t* d, size_t n)
    { return dc_codec::encode(d, n); }
    static std::vector<uint8_t> external_decode(const uint8_t* d, size_t n, size_t e)
    { return dc_codec::decode(d, n, e); }
};

int main() {
    std::string s(8000, 'q');
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    const auto original = c.to_bytes();
    gc::compress::pre_op(c, dc_policy{});
    const size_t packed = c.total_bytes();
    gc::compress::post_op(c, dc_policy{});
    const bool ok = (c.to_bytes() == original);
    std::printf("04 external %zu -> %zu B  %s\n", original.size(), packed, ok ? "PASS":"FAIL");
    return ok ? 0 : 1;
}
```

### 05 — files + memory in one container, internal directory

```cpp
// ex05.cpp — load files, append memory, insert a record, compress, encrypt.
#include "gc_compression.hpp"
#include <cstdio>
namespace gc = genetic_cipher;

int main() {
    { std::ofstream f("notes.txt"); f << std::string(3000, 'n'); }
    { std::ofstream f("table.bin", std::ios::binary);
      for (uint32_t i = 0; i < 512; ++i) { const uint32_t v = i*7; f.write(reinterpret_cast<const char*>(&v), 4); } }

    gc::compress::bundle_t bundle;
    bundle.add_file("notes.txt");
    bundle.add_file("table.bin");
    const uint8_t mem[] = {1,2,3,4,5,6,7,8};
    bundle.add_memory("inline.bin", mem, sizeof mem);

    gc::container_t c(4096, gc::BitMode::BYTE);
    bundle.build(c);                                   // append_bytes path
    const auto original = c.to_bytes();

    gc::compress::pre_op(c);
    gc::GeneticCipher<gc::BitMode::BYTE, gc::Scatter<>, gc::Diffuse<>> x;
    x.set_password("pw"); x.set_electronic_password("ep");
    x.encrypt_container(c);
    const size_t ct = c.total_bytes();
    x.decrypt_container(c);
    gc::compress::post_op(c);

    const bool ok = (c.to_bytes() == original);
    auto entries = gc::compress::bundle_t::parse(c);
    std::printf("05 bundle  %zu -> %zu B  entries=%zu  %s\n",
                original.size(), ct, entries.size(), ok ? "PASS" : "FAIL");
    for (const auto& e : entries)
        std::printf("   %-12s %zu B\n", e.name.c_str(), e.bytes.size());
    return ok ? 0 : 1;
}
```

### 06 — recognition report

```cpp
// ex06.cpp — classification across data kinds. Ratio only, never correctness.
#include "gc_compression.hpp"
#include <cstdio>
namespace gc = genetic_cipher;

static void report(const char* label, const std::vector<uint8_t>& b) {
    const auto cls = gc::compress::sniff(b.data(), b.size());
    gc::compress::compression_policy_t<> pol;
    const auto codec = pol.select(cls);
    gc::container_t c(4096, gc::BitMode::BYTE);
    c.append_bytes(b.data(), b.size());
    const size_t before = c.total_bytes();
    gc::compress::pre_op(c);
    const size_t after = c.total_bytes();
    gc::compress::post_op(c);
    const bool ok = (c.to_bytes() == b);
    std::printf("%-14s %-18s codec=%d %6zu -> %6zu  %s\n",
                label, gc::compress::class_name(cls), int(codec), before, after,
                ok ? "PASS" : "FAIL");
}

int main() {
    report("text", std::vector<uint8_t>(4096, 'a'));
    std::vector<uint8_t> num; for (uint32_t i=0;i<1024;++i){const uint32_t v=i*3;
        for(int k=0;k<4;++k) num.push_back(uint8_t(v>>(8*k)));}
    report("numeric", num);
    std::vector<uint8_t> gz{0x1f,0x8b,0x08,0x00}; gz.resize(4096, 0xAB);
    report("gzip", gz);
    std::vector<uint8_t> photo(4096); for(size_t i=0;i<photo.size();++i) photo[i]=uint8_t(i*7919);
    report("noise", photo);
    return 0;
}
```

Build: `g++ -std=c++20 -O2 exNN.cpp -o exNN -lcrypto`

---

## Notes

**Where your libraries bind.** Three slots, each one function pair: `gzip_codec::deflate_raw` / `decode` for DEFLATE, `external_codec_t` (or your own `dc_codec`) for `data_compression`, and `predictor_t::predict` / `unpredict` for the block predictor. Nothing else in the plugin changes. The fallbacks are complete and dependency-free, so the examples run before you bind anything.

**Predictor alignment.** `predict()` is a no-op unless `raw_size % ((width/8) * lanes) == 0`. The frame records whether it actually ran, so the inverse never applies a transform that wasn't applied. If your `predictor` handles ragged tails internally, drop the `aligned()` guard and let it own the boundary.

**Compression before encryption leaks compressibility.** That is the CRIME/BREACH class of issue: if attacker-controlled plaintext is compressed alongside a secret in the same frame, output length reveals information about the secret. Fine for archival use; not fine for a protocol mixing untrusted input with secrets. `minimum_encrypted_size` padding in your settings mitigates length granularity but does not remove the channel.

**LZW width choice.** I used fixed 12-bit codes rather than variable 9→16 because the width-increment handshake is where LZW implementations usually desynchronise, and I cannot test this here. If ratio on your residual streams needs the variable-width form, that is the one place I would extend first — with a round-trip fuzz over the width boundaries at 511/512, 1023/1024, 2047/2048.

**Not compiled or run.** No tool budget this turn. The first two checks I would make: `lzw_codec::decode(encode(x)) == x` over random inputs of length 0…8192 (that exercises CLEAR rollover and the KwKwK path), and `predictor_t::unpredict(predict(x)) == x` for each width and lane count. Those two properties are what everything else rests on.
