// gcgen.cpp - genetic_cipher component generator (v2).
//
//   .gc definition  ->  core header + C-ABI library + loader + bindings + tools
//
// Build:  g++ -std=c++20 -O2 -I<dir with genetic_seed.hpp, gc_libseal.hpp> gcgen.cpp -o gcgen
//
// v2 changes (see README_GCGEN.md): live settings table checked against the real
// header, wide-seed (SHAKE256) keying incl. seed_bytes / kdf_rounds, library-style
// API (set_password / set_electronic_password / set_seed / encrypt / decrypt),
// length-framed output, an encrypted-socket header, sealed libraries.
#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <sys/wait.h>

#include "gc_libseal.hpp"
#include "gcgen_templates.hpp"

namespace fs = std::filesystem;

// ------------------------------------------------------------------ logging --
namespace glog {
enum class level { info, warn, error, tool };
static std::ofstream sink;
static bool verbose = false;
static int warnings = 0;
static const char* tag(level l) {
    switch (l) { case level::info: return "INFO"; case level::warn: return "WARN";
                 case level::error: return "ERR "; default: return "TOOL"; }
}
static void emit(level l, const std::string& m) {
    if (l == level::warn) ++warnings;
    if (l == level::tool && !verbose) { if (sink.is_open()) sink << m << "\n"; return; }
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char s[32]; std::strftime(s, sizeof s, "%H:%M:%S", std::localtime(&t));
    std::string line = std::string("[") + s + "] " + tag(l) + "  " + m;
    std::cout << line << "\n";
    if (sink.is_open()) { sink << line << "\n"; sink.flush(); }
}
static void info(const std::string& m) { emit(level::info, m); }
static void warn(const std::string& m) { emit(level::warn, m); }
static void error(const std::string& m) { emit(level::error, m); }
static void tool(const std::string& m) { emit(level::tool, m); }
}

// ----------------------------------------------------------------- registry --
enum class kind { grain_op, bitwise_op, mixer_pack, mode_op, plain_op, shape_op, terminal, growth };
struct op_spec { kind k; const char* cpp; bool grain = false; bool mixers = false;
                 size_t min_bits = 1; bool even_bits = false; };

static const std::map<std::string, op_spec>& registry() {
    static const std::map<std::string, op_spec> r = {
    {"scatter",{kind::grain_op,"Scatter",true}}, {"shuffle",{kind::grain_op,"Shuffle",true}},
    {"diffuse",{kind::grain_op,"Diffuse",true}}, {"mix",{kind::grain_op,"Mix",true}},
    {"mix_rotate_xor",{kind::grain_op,"MixRotateXor",true,false,2}},
    {"hash_chain_mixer",{kind::grain_op,"HashChainMixer",true}},
    {"permute",{kind::grain_op,"Permute",true}}, {"rotate",{kind::grain_op,"Rotate",true}},
    {"flip",{kind::grain_op,"Flip",true}}, {"swap",{kind::grain_op,"Swap",true}},
    {"buffer_bitwise",{kind::grain_op,"BufferBitwiseTransform",true}},
    {"buffer_bitwise128",{kind::grain_op,"BufferBitwiseTransform128",true,false,128}},
    {"radix_dictionary",{kind::grain_op,"RadixDictionaryTransform",true}},
    {"arith_negate",{kind::grain_op,"ArithmeticNegate",true}}, {"arith_add",{kind::grain_op,"ArithmeticAdd",true}},
    {"arith_sub",{kind::grain_op,"ArithmeticSub",true}}, {"arith_mul",{kind::grain_op,"ArithmeticMul",true}},
    {"arith_div",{kind::grain_op,"ArithmeticDiv",true}},
    {"byte_swap",{kind::grain_op,"ByteSwap",true,false,16}}, {"byte_reverse",{kind::grain_op,"ByteReverse",true,false,8}},
    {"byte_rotate",{kind::grain_op,"ByteRotate",true,false,16}},
    {"word_swap",{kind::grain_op,"WordSwap",true,false,32,true}}, {"word_mix",{kind::grain_op,"WordMix",true,false,32,true}},
    {"xorshift",{kind::grain_op,"TransformXorShift",true}}, {"chacha_legacy",{kind::grain_op,"TransformChaCha",true}},
    {"sbox",{kind::grain_op,"TransformSbox",true}},
    {"chunk_permute",{kind::grain_op,"ChunkPermute",true}}, {"chunk_cascade",{kind::grain_op,"ChunkCascade",true}},
    {"cascade",{kind::grain_op,"Cascade",true}}, {"spiral",{kind::grain_op,"Spiral",true}},
    {"interleave",{kind::grain_op,"Interleave",true}}, {"entangle",{kind::grain_op,"Entangle",true}},
    {"fractal_permute",{kind::grain_op,"FractalPermute",true}},
    {"not",{kind::bitwise_op,"BitwiseNot"}}, {"rotl",{kind::bitwise_op,"BitwiseRotL"}},
    {"rotr",{kind::bitwise_op,"BitwiseRotR"}}, {"reverse",{kind::bitwise_op,"BitwiseReverse"}},
    {"swap_nibbles",{kind::bitwise_op,"BitwiseSwapNibbles"}}, {"gray",{kind::bitwise_op,"BitwiseGrayCode"}},
    {"xor",{kind::bitwise_op,"BitwiseXor"}}, {"and",{kind::bitwise_op,"BitwiseAnd"}}, {"or",{kind::bitwise_op,"BitwiseOr"}},
    {"avalanche",{kind::mixer_pack,"Avalanche",false,true}}, {"chaos_inject",{kind::mixer_pack,"ChaosInject",false,true}},
    {"buffer_mixer",{kind::mixer_pack,"BufferMixer",false,true}}, {"dual_block_weave",{kind::mixer_pack,"DualBlockWeave",false,true}},
    {"instruction_cascade",{kind::mixer_pack,"InstructionCascade",false,true}},
    {"state_machine_mix",{kind::mixer_pack,"StateMachineMix",false,true}},
    {"loop_fusion",{kind::mixer_pack,"LoopFusion",false,true}}, {"block_resonance",{kind::mixer_pack,"BlockResonance",false,true}},
    {"push_mode",{kind::mode_op,"PushMode"}}, {"pop_mode",{kind::mode_op,"PopMode"}},
    {"switch_mode",{kind::mode_op,"SwitchMode"}}, {"mode_cycle",{kind::mode_op,"ModeCycle"}},
    {"mode_feedback",{kind::mode_op,"ModeFeedback"}},
    {"parallel_scatter",{kind::plain_op,"ParallelScatter"}}, {"parallel_shuffle",{kind::plain_op,"ParallelShuffle"}},
    {"parallel_diffuse",{kind::plain_op,"ParallelDiffuse"}},
    {"noise_white",{kind::plain_op,"NoiseWhite"}}, {"noise_pink",{kind::plain_op,"NoisePink"}},
    {"noise_brown",{kind::plain_op,"NoiseBrown"}}, {"noise_gaussian",{kind::plain_op,"NoiseGaussian"}},
    {"noise_impulse",{kind::plain_op,"NoiseImpulse"}}, {"noise_quantum",{kind::plain_op,"NoiseQuantum"}},
    {"noise_adaptive",{kind::plain_op,"NoiseAdaptive"}}, {"noise_structured",{kind::plain_op,"NoiseStructured"}},
    {"noise_chaotic",{kind::plain_op,"NoiseChaotic"}},
    {"spiral_transform",{kind::plain_op,"SpiralTransform"}}, {"voronoi_transform",{kind::plain_op,"VoronoiTransform"}},
    {"fractal_transform",{kind::plain_op,"FractalTransform"}}, {"mobius_transform",{kind::plain_op,"MobiusTransform"}},
    {"hyperbolic_transform",{kind::plain_op,"HyperbolicTransform"}}, {"nested_subdivide",{kind::plain_op,"NestedSubdivide"}},
    {"strip_band_weave",{kind::plain_op,"StripBandWeave"}},
    {"square",{kind::shape_op,"SquareTransform"}}, {"circle",{kind::shape_op,"CircleTransform"}},
    {"triangle",{kind::shape_op,"TriangleTransform"}}, {"pentagon",{kind::shape_op,"PentagonTransform"}},
    {"hexagon",{kind::shape_op,"HexagonTransform"}}, {"octagon",{kind::shape_op,"OctagonTransform"}},
    {"modexp",{kind::shape_op,"ModExpTransform",false,false,4}}, {"discretelog",{kind::shape_op,"DiscreteLogTransform",false,false,4}},
    {"prime_index",{kind::shape_op,"PrimeIndexPermute"}}, {"prime_cascade",{kind::shape_op,"PrimeFactorCascade"}},
    {"continued_fraction",{kind::shape_op,"ContinuedFractionTransform"}}, {"stern_brocot",{kind::shape_op,"SternBrocotPermute"}},
    {"pqc",{kind::terminal,"TransformPQC"}},
    {"chacha_aead",{kind::terminal,"TransformChaCha20Poly1305"}},
    {"stealth_growth",{kind::growth,"StealthGrowth"}},
    };
    return r;
}
static const std::map<std::string, std::string>& mixer_names() {
    static const std::map<std::string, std::string> m =
        {{"xor","MixerXor"},{"add","MixerAdd"},{"rotate","MixerRotate"},{"multiply","MixerMultiply"}};
    return m;
}
static const std::map<std::string, std::string>& gray_names() {
    static const std::map<std::string, std::string> g =
        {{"standard","Standard"},{"shifted","Shifted"},{"left","Left"},{"split","Split"},{"rotated","Rotated"}};
    return g;
}

// ----------------------------------------------------------------- settings --
// effect: live      = read by the header on the component path
//         container = used by the generated code to build the container
//         ignored   = accepted, but the header never reads it here (warned)
enum class sval { integer, real, boolean, word };
enum class seffect { live, container, ignored };
struct setting_spec { const char* field; sval type; seffect effect; };
static const std::map<std::string, setting_spec>& settings_table() {
    static const std::map<std::string, setting_spec> t = {
    {"scatter_passes",{"scatter_passes",sval::integer,seffect::live}},
    {"shuffle_passes",{"shuffle_passes",sval::integer,seffect::live}},
    {"diffusion_rounds",{"diffusion_rounds",sval::integer,seffect::live}},
    {"noise_level",{"noise_level",sval::real,seffect::live}},
    {"enable_rotation",{"enable_rotation",sval::boolean,seffect::live}},
    {"enable_flip",{"enable_flip",sval::boolean,seffect::live}},
    {"minimum_encrypted_size",{"minimum_encrypted_size",sval::integer,seffect::live}},
    {"shape_coverage",{"shape_distribution.coverage_percentage",sval::real,seffect::live}},
    {"shape_subdivision",{"shape_distribution.subdivision_percentage",sval::real,seffect::live}},
    {"shape_min_size",{"shape_distribution.min_subdivision_size",sval::integer,seffect::live}},
    {"shape_max_size",{"shape_distribution.max_subdivision_size",sval::integer,seffect::live}},
    {"shape_recursive",{"shape_distribution.recursive_subdivisions",sval::boolean,seffect::live}},
    {"shape_depth",{"shape_distribution.recursion_depth",sval::integer,seffect::live}},
    // keying: only meaningful on the wide-seed path, which components always use
    {"key_derivation_rounds",{"key_derivation_rounds",sval::integer,seffect::live}},
    {"seed_bytes",{"seed_bytes",sval::integer,seffect::live}},
    {"container_chunk_size",{"container_chunk_size",sval::integer,seffect::container}},
    // archive/file-path settings, not used by in-memory component calls
    {"chunk_size",{"chunk_size",sval::integer,seffect::ignored}},
    {"file_access_mode",{"file_access_mode",sval::word,seffect::ignored}},
    // present in EncryptionSettings but never read anywhere in genetic_cipher.hpp
    {"parallel_threads",{"parallel_threads",sval::integer,seffect::ignored}},
    {"window_size",{"window_size",sval::integer,seffect::ignored}},
    {"stream_buffer_size",{"stream_buffer_size",sval::integer,seffect::ignored}},
    {"read_buffer_size",{"read_buffer_size",sval::integer,seffect::ignored}},
    {"preserve_timestamps",{"preserve_timestamps",sval::boolean,seffect::ignored}},
    {"enable_avalanche_boost",{"enable_avalanche_boost",sval::boolean,seffect::ignored}},
    {"delete_input_after_encryption",{"delete_input_after_encryption",sval::boolean,seffect::ignored}},
    {"enable_3d_shapes",{"enable_3d_shapes",sval::boolean,seffect::ignored}},
    {"enable_adaptive_shapes",{"enable_adaptive_shapes",sval::boolean,seffect::ignored}},
    {"enable_adaptive_noise",{"enable_adaptive_noise",sval::boolean,seffect::ignored}},
    {"enable_white_noise",{"enable_white_noise",sval::boolean,seffect::ignored}},
    {"enable_pink_noise",{"enable_pink_noise",sval::boolean,seffect::ignored}},
    {"enable_brown_noise",{"enable_brown_noise",sval::boolean,seffect::ignored}},
    {"enable_gaussian_noise",{"enable_gaussian_noise",sval::boolean,seffect::ignored}},
    {"enable_impulse_noise",{"enable_impulse_noise",sval::boolean,seffect::ignored}},
    {"enable_quantum_noise",{"enable_quantum_noise",sval::boolean,seffect::ignored}},
    };
    return t;
}

// ----------------------------------------------------------------------- IR --
struct node { std::string name; std::vector<std::string> grain, mixers;
              std::map<std::string, std::string> params; size_t line = 0; };
struct pipeline_def { std::string width = "byte"; std::vector<std::string> modes; std::vector<node> ops; };
struct cipher_def { std::string name; pipeline_def pipe; std::map<std::string, std::string> settings; size_t line = 0; };
struct pool_def {
    std::string name;
    size_t lo = 1, hi = 4;
    std::string selection = "random", rotation = "forward";
    std::string traversal = "select_one_leaf", phase = "at_leaf", scope = "per_message";
    std::vector<size_t> sequence;
    std::vector<uint32_t> weights;
    std::vector<std::string> members;
    size_t line = 0;
};
struct param_def { std::string name, kind, def; bool required = false; };
struct spec {
    std::string comment, name = "component", version = "1.0.0", prng = "CryptographicPRNG";
    std::map<std::string, std::string> settings;
    std::map<std::string, std::vector<std::string>> build;
    std::vector<std::string> targets, cpp;
    std::vector<param_def> params;
    pipeline_def pipeline;
    std::vector<cipher_def> ciphers;
    std::vector<pool_def> pools;
};

static size_t width_bits(const std::string& w) {
    static const std::map<std::string, size_t> n = {{"bit1",1},{"bit2",2},{"bit3",3},{"nibble",4},{"bit5",5},
        {"bit6",6},{"byte",8},{"word16",16},{"word32",32},{"word64",64},{"block",128}};
    auto i = n.find(w); if (i != n.end()) return i->second;
    char* e = nullptr; const unsigned long v = std::strtoul(w.c_str(), &e, 10);
    return (e && !*e && !w.empty()) ? size_t(v) : 0;
}
static std::string width_expr(const std::string& w) {
    static const std::map<std::string, std::string> n = {{"bit1","BIT_1"},{"bit2","BIT_2"},{"bit3","BIT_3"},
        {"nibble","NIBBLE"},{"bit5","BIT_5"},{"bit6","BIT_6"},{"byte","BYTE"},{"word16","WORD16"},
        {"word32","WORD32"},{"word64","WORD64"},{"block","BLOCK"}};
    auto i = n.find(w);
    if (i != n.end()) return "gc::BitMode::" + i->second;
    return "gc::make_bit_mode(" + std::to_string(width_bits(w)) + ")";
}

// ------------------------------------------------------------------- parser --
struct parse_error : std::runtime_error { using std::runtime_error::runtime_error; };
static std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \r"); if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(" \r") - a + 1);
}
static std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> o; std::istringstream is(s); std::string t;
    while (is >> t) o.push_back(t); return o;
}
static bool is_ident(const std::string& s) {
    if (s.empty() || !(std::isalpha(uint8_t(s[0])) || s[0] == '_')) return false;
    for (char c : s) if (!(std::isalnum(uint8_t(c)) || c == '_')) return false;
    return true;
}
static size_t to_size(const std::string& s, size_t line, const char* what) {
    char* e = nullptr; const unsigned long long v = std::strtoull(s.c_str(), &e, 0);
    if (s.empty() || !e || *e || s[0] == '-')
        throw parse_error("line " + std::to_string(line) + ": " + what + " expects a non-negative integer, got '" + s + "'");
    return size_t(v);
}
static constexpr size_t kNoOp = static_cast<size_t>(-1);

static spec parse(const std::string& text) {
    spec sp;
    const size_t open = text.find("/*"), lead = text.find_first_not_of(" \t\r\n");
    if (open == std::string::npos || lead != open)
        throw parse_error("line 1: a /* ... */ comment block is required at the top");
    const size_t close = text.find("*/", open);
    if (close == std::string::npos) throw parse_error("unterminated comment block");
    sp.comment = text.substr(open, close + 2 - open);

    std::istringstream is(text.substr(close + 2));
    std::string raw; size_t lineno = 1;
    for (char c : sp.comment) if (c == '\n') ++lineno;

    // Frames carry an INDEX, not a pointer: a growing vector would invalidate it.
    struct frame { size_t indent; std::string section; size_t op; };
    std::vector<frame> stack;
    bool in_cpp = false; size_t cpp_indent = 0;

    while (std::getline(is, raw)) {
        ++lineno;
        if (raw.find('\t') != std::string::npos) throw parse_error("line " + std::to_string(lineno) + ": tabs are not allowed");
        const std::string body = trim(raw);
        if (body.empty() || body[0] == '#') continue;
        const size_t indent = raw.find_first_not_of(' ');
        auto err = [&](const std::string& m) -> parse_error { return parse_error("line " + std::to_string(lineno) + ": " + m); };

        if (in_cpp) {
            if (indent > cpp_indent) {
                // keep relative indentation; never index past the end of a short line
                sp.cpp.push_back(raw.substr(std::min(indent, cpp_indent + 4)));   // strip at most the block indent
                continue;
            }
            in_cpp = false;
        }
        while (!stack.empty() && indent <= stack.back().indent) stack.pop_back();
        const auto w = split_ws(body);
        const std::string head = w[0];
        const std::string section = stack.empty() ? "" : stack.back().section;

        if (indent == 0) {
            if (head == "component") {
                if (w.size() < 2) throw err("component needs a name");
                sp.name = w[1]; stack.push_back({0, "component", kNoOp});
            } else if (head == "cipher") {
                if (w.size() < 2) throw err("cipher needs a name");
                sp.ciphers.push_back({w[1], {}, {}, lineno});
                stack.push_back({0, "cipher", kNoOp});
            } else if (head == "pool") {
                if (w.size() < 2) throw err("pool needs a name");
                pool_def pd; pd.name = w[1]; pd.line = lineno; sp.pools.push_back(std::move(pd));
                stack.push_back({0, "pool", kNoOp});
            } else if (head == "build" || head == "targets" || head == "declares" || head == "settings" || head == "params") {
                stack.push_back({0, head, kNoOp});
            } else if (head == "pipeline") {
                stack.push_back({0, "pipeline", kNoOp});
            } else throw err("unknown section '" + head + "'");
            continue;
        }
        if (section == "component") {
            if (w.size() < 2) throw err("expected key value");
            if (head == "version") sp.version = w[1];
            else if (head == "prng") sp.prng = w[1];
            else if (head == "seed_bytes") sp.settings["seed_bytes"] = w[1];
            else if (head == "kdf_rounds" || head == "key_derivation_rounds") sp.settings["key_derivation_rounds"] = w[1];
            else if (head == "abi") glog::warn("line " + std::to_string(lineno) + ": 'abi' is fixed by the generator (2); ignored");
            else if (head == "width" || head == "modes") throw err("'" + head + "' moved into the pipeline section");
            else throw err("unknown component key '" + head + "'");
        } else if (section == "build") {
            if (w.size() < 2) throw err("expected key value");
            sp.build[head].assign(w.begin() + 1, w.end());
        } else if (section == "targets") {
            sp.targets.push_back(head);
        } else if (section == "settings") {
            if (w.size() < 2) throw err("expected key value");
            sp.settings[head] = w[1];
        } else if (section == "params") {
            if (w.size() < 2) throw err("param needs a name and kind");
            param_def p; p.name = w[0]; p.kind = w[1];
            static const std::set<std::string> kinds = {"u64", "u32", "bool", "text", "bytes"};
            if (!is_ident(p.name)) throw err("param name '" + p.name + "' is not an identifier");
            if (!kinds.count(p.kind)) throw err("unknown param kind '" + p.kind + "'");
            if (w.size() >= 3 && w[2] == "required") p.required = true;
            else if (w.size() >= 4 && w[2] == "default") p.def = w[3];
            else if (w.size() >= 3) throw err("expected 'required' or 'default <value>'");
            else p.def = (p.kind == "text" || p.kind == "bytes") ? "" : "0";
            sp.params.push_back(p);
        } else if (section == "declares") {
            if (head != "cpp") throw err("expected 'cpp'");
            in_cpp = true; cpp_indent = indent;
        } else if (section == "cipher") {
            if (head == "settings") stack.push_back({indent, "csettings", kNoOp});
            else if (head == "pipeline") stack.push_back({indent, "cpipeline", kNoOp});
            else throw err("unknown cipher key '" + head + "'");
        } else if (section == "csettings") {
            if (w.size() < 2) throw err("expected key value");
            sp.ciphers.back().settings[head] = w[1];
        } else if (section == "pool") {
            pool_def& p = sp.pools.back();
            if (head == "seed") glog::warn("line " + std::to_string(lineno) + ": pool 'seed' is now a runtime argument of pool_encrypt/pool_decrypt; ignored");
            else if (head == "run") {
                if (w.size() < 3) throw err("run needs min and max");
                p.lo = to_size(w[1], lineno, "run min"); p.hi = to_size(w[2], lineno, "run max");
            } else if (head == "selection" || head == "rotation" || head == "traversal" || head == "phase" || head == "scope") {
                if (w.size() != 2) throw err(head + " needs exactly one value");
                if (head == "selection") p.selection = w[1];
                else if (head == "rotation") p.rotation = w[1];
                else if (head == "traversal") p.traversal = w[1];
                else if (head == "phase") p.phase = w[1];
                else p.scope = w[1];
            } else if (head == "sequence") {
                if (w.size() < 2) throw err("sequence needs one or more member indexes (zero-based)");
                for (size_t i = 1; i < w.size(); ++i) p.sequence.push_back(to_size(w[i], lineno, "sequence index"));
            } else if (head == "weights") {
                if (w.size() < 2) throw err("weights needs one positive weight per member");
                for (size_t i = 1; i < w.size(); ++i) {
                    const size_t v = to_size(w[i], lineno, "member weight");
                    if (v > UINT32_MAX) throw err("member weight exceeds uint32 range");
                    p.weights.push_back(uint32_t(v));
                }
            } else if (head == "member") {
                if (w.size() < 2) throw err("member needs a cipher name");
                p.members.push_back(w[1]);
                if (w.size() == 4 && w[2] == "weight") {
                    const size_t v = to_size(w[3], lineno, "member weight");
                    if (v > UINT32_MAX) throw err("member weight exceeds uint32 range");
                    p.weights.push_back(uint32_t(v));
                } else if (w.size() != 2) throw err("member syntax: member <cipher> [weight <positive-integer>]");
            } else throw err("unknown pool key '" + head + "'");
        } else if (section == "pipeline" || section == "cpipeline") {
            pipeline_def& pipe = (section == "cpipeline") ? sp.ciphers.back().pipe : sp.pipeline;
            const size_t parent = stack.back().op;
            if (parent != kNoOp && indent > stack.back().indent) {
                node& n = pipe.ops[parent];
                if (head == "grain") n.grain.assign(w.begin() + 1, w.end());
                else if (head == "mixers") n.mixers.assign(w.begin() + 1, w.end());
                else if (w.size() >= 2) n.params[head] = w[1];
                else throw err("bad parameter");
            } else if (head == "width") {
                if (w.size() < 2) throw err("width needs a value");
                pipe.width = w[1];
            } else if (head == "modes") {
                if (w.size() < 2) throw err("modes needs at least one width");
                pipe.modes.assign(w.begin() + 1, w.end());
            } else {
                pipe.ops.push_back({head, {}, {}, {}, lineno});
                stack.push_back({indent, section, pipe.ops.size() - 1});
            }
        } else throw err("stray indented line");
    }
    return sp;
}

// ---------------------------------------------------------------- validator --
static std::string setting_value(const setting_spec& s, const std::string& k, const std::string& v) {
    switch (s.type) {
    case sval::boolean:
        if (v == "yes" || v == "true" || v == "1") return "true";
        if (v == "no" || v == "false" || v == "0") return "false";
        throw parse_error("setting '" + k + "' expects yes/no, got '" + v + "'");
    case sval::word: return v;
    case sval::real: {
        char* e = nullptr; const double d = std::strtod(v.c_str(), &e);
        if (v.empty() || !e || *e) throw parse_error("setting '" + k + "' expects a number, got '" + v + "'");
        if (d < 0) throw parse_error("setting '" + k + "' must be non-negative");
        return v;
    }
    default: {
        char* e = nullptr; const long long n = std::strtoll(v.c_str(), &e, 0);
        if (v.empty() || !e || *e) throw parse_error("setting '" + k + "' expects an integer, got '" + v + "'");
        if (n < 0) throw parse_error("setting '" + k + "' must be non-negative");
        return std::to_string(n);
    }
    }
}
static void validate_settings(const std::map<std::string, std::string>& kv) {
    for (const auto& [k, v] : kv) {
        auto i = settings_table().find(k);
        if (i == settings_table().end()) throw parse_error("unknown setting '" + k + "'");
        const std::string val = setting_value(i->second, k, v);
        if (k == "key_derivation_rounds" && std::stoll(val) < 1) throw parse_error("kdf_rounds must be >= 1");
        if (k == "container_chunk_size" && std::stoll(val) < 1) throw parse_error("container_chunk_size must be >= 1");
        if (k == "seed_bytes") {
            const unsigned long long n = std::stoull(val);
            if (n && (!genetic_seed::is_pow2(size_t(n)) || n < genetic_seed::kMinSeedBytes || n > genetic_seed::kMaxSeedBytes))
                throw parse_error("seed_bytes must be 0 (auto) or a power of two between 16 and 1048576, got " + val);
        }
    }
    auto mn = kv.find("shape_min_size"), mx = kv.find("shape_max_size");
    if (mn != kv.end() && std::stoll(mn->second) < 2) throw parse_error("shape_min_size must be >= 2");
    if (mn != kv.end() && mx != kv.end() && std::stoll(mx->second) < std::stoll(mn->second))
        throw parse_error("shape_max_size must be >= shape_min_size");
}
static void validate_pipeline(const pipeline_def& pipe, const std::string& where, bool member) {
    const size_t bits = width_bits(pipe.width);
    auto bad_width = [](size_t b) { return b < 1 || b > 128 || (b > 64 && b != 128); };
    if (bad_width(bits)) throw parse_error(where + ": width must be 1..64 or 128 (the library rejects 65..127), got '" + pipe.width + "'");
    if (pipe.ops.empty()) throw parse_error(where + ": pipeline is empty");
    for (const auto& m : pipe.modes)
        if (bad_width(width_bits(m))) throw parse_error(where + ": mode width '" + m + "' must be 1..64 or 128");
    bool term = false, growth = false;
    for (size_t i = 0; i < pipe.ops.size(); ++i) {
        const node& n = pipe.ops[i];
        const std::string at = "line " + std::to_string(n.line) + ": ";
        auto it = registry().find(n.name);
        if (it == registry().end())
            throw parse_error(at + "unknown operation '" + n.name + "'. An unregistered tag is a silent no-op in both directions.");
        const op_spec& o = it->second;
        const bool last = (i + 1 == pipe.ops.size());
        if (n.name == "pqc")
            throw parse_error(at + "'pqc' needs ML-KEM key objects (public/private key) that a component cannot carry; use chacha_aead");
        if (!n.grain.empty() && !o.grain) throw parse_error(at + "'" + n.name + "' takes no grain list");
        if (!n.mixers.empty() && !o.mixers) throw parse_error(at + "'" + n.name + "' takes no mixer list");
        for (const auto& g : n.grain) if (!gray_names().count(g)) throw parse_error(at + "unknown gray style '" + g + "'");
        for (const auto& m : n.mixers) if (!mixer_names().count(m)) throw parse_error(at + "unknown mixer '" + m + "' (xor add rotate multiply)");
        if (bits < o.min_bits) throw parse_error(at + "'" + n.name + "' needs width >= " + std::to_string(o.min_bits));
        if (o.even_bits && (bits & 1)) throw parse_error(at + "'" + n.name + "' needs an even width");
        if (o.k == kind::terminal) {
            if (member) throw parse_error(at + "terminal stages are not allowed in pool member ciphers");
            if (term) throw parse_error(where + ": only one terminal stage");
            if (!last) throw parse_error(at + "terminal must be last");
            if (bits > 64) throw parse_error(where + ": terminal stages are scalar-only (width <= 64)");
            if (bits % 8) throw parse_error(where + ": terminal stages need a byte-multiple width");
            term = true;
        }
        if (o.k == kind::growth) {
            if (member) throw parse_error(at + "stealth_growth is not allowed in pool member ciphers");
            if (!last) throw parse_error(at + "stealth_growth must be last");
            if (bits % 8) throw parse_error(where + ": stealth_growth needs a byte-multiple width");
            growth = true;
        }
    }
    if (term && growth) throw parse_error(where + ": stealth_growth and terminal cannot both be last");
}
static void validate(const spec& sp) {
    if (!is_ident(sp.name)) throw parse_error("component name '" + sp.name + "' is not a valid identifier");
    validate_settings(sp.settings);
    validate_pipeline(sp.pipeline, "component " + sp.name, false);
    std::set<std::string> seen;
    std::set<std::string> member_names;
    for (const auto& p : sp.pools) for (const auto& m : p.members) member_names.insert(m);
    for (const auto& c : sp.ciphers) {
        if (!is_ident(c.name)) throw parse_error("cipher name '" + c.name + "' is not a valid identifier");
        if (!seen.insert(c.name).second) throw parse_error("duplicate cipher '" + c.name + "'");
        validate_settings(c.settings);
        validate_pipeline(c.pipe, "cipher " + c.name, member_names.count(c.name) > 0);
    }
    const size_t pw = width_bits(sp.pipeline.width);
    std::set<std::string> pnames;
    for (const auto& p : sp.pools) {
        if (!is_ident(p.name)) throw parse_error("pool name '" + p.name + "' is not a valid identifier");
        if (!pnames.insert(p.name).second) throw parse_error("duplicate pool '" + p.name + "'");
        if (p.members.empty()) throw parse_error("line " + std::to_string(p.line) + ": pool '" + p.name + "' has no members");
        if (p.lo < 1 || p.hi < p.lo) throw parse_error("pool '" + p.name + "': bad run range");
        const std::set<std::string> selections = {"random", "round_robin", "shuffle_cycle", "weighted_random", "sequence"};
        const std::set<std::string> rotations = {"forward", "reverse", "ping_pong", "random_permutation"};
        const std::set<std::string> traversals = {"select_one_leaf", "all_leaves", "depth_first", "breadth_first"};
        const std::set<std::string> phases = {"at_leaf", "on_descent", "on_return", "descent_and_return"};
        const std::set<std::string> scopes = {"per_message", "per_round", "per_chunk", "continuous"};
        if (!selections.count(p.selection)) throw parse_error("pool '" + p.name + "': unknown selection '" + p.selection + "'");
        if (!rotations.count(p.rotation)) throw parse_error("pool '" + p.name + "': unknown rotation '" + p.rotation + "'");
        if (!traversals.count(p.traversal)) throw parse_error("pool '" + p.name + "': unknown traversal '" + p.traversal + "'");
        if (!phases.count(p.phase)) throw parse_error("pool '" + p.name + "': unknown phase '" + p.phase + "'");
        if (!scopes.count(p.scope)) throw parse_error("pool '" + p.name + "': unknown scope '" + p.scope + "'");
        if (p.scope == "per_chunk" || p.scope == "continuous")
            throw parse_error("pool '" + p.name + "': scope '" + p.scope + "' requires stateful cross-call schedule storage; generated C ABI currently supports per_message and per_round");
        if (p.phase != "at_leaf")
            throw parse_error("pool '" + p.name + "': phase '" + p.phase + "' requires nested pool members; this gcgen version accepts cipher leaves only");
        if (p.traversal != "select_one_leaf" && p.selection != "random")
            throw parse_error("pool '" + p.name + "': all-leaf traversal uses rotation; selection must be random (default)");
        if (p.selection == "sequence" && p.sequence.empty()) throw parse_error("pool '" + p.name + "': selection sequence requires 'sequence <zero-based indexes...>'");
        if (p.selection != "sequence" && !p.sequence.empty()) throw parse_error("pool '" + p.name + "': sequence directive requires selection sequence");
        if (p.selection == "weighted_random" && p.weights.empty()) throw parse_error("pool '" + p.name + "': weighted_random requires weights");
        if (!p.weights.empty() && p.weights.size() != p.members.size()) throw parse_error("pool '" + p.name + "': weights count must equal member count");
        if (p.selection != "weighted_random" && !p.weights.empty()) throw parse_error("pool '" + p.name + "': weights require selection weighted_random");
        for (uint32_t w : p.weights) if (!w) throw parse_error("pool '" + p.name + "': weights must be positive");
        for (size_t index : p.sequence) if (index >= p.members.size()) throw parse_error("pool '" + p.name + "': sequence index " + std::to_string(index) + " is outside member list");
        for (const auto& m : p.members) {
            const cipher_def* found = nullptr;
            for (const auto& c : sp.ciphers) if (c.name == m) found = &c;
            if (!found) throw parse_error("pool '" + p.name + "': unknown member cipher '" + m + "'");
            const size_t mw = width_bits(found->pipe.width);
            const size_t big = std::max(pw, mw), small = std::min(pw, mw);
            if (big % small != 0)
                throw parse_error("pool '" + p.name + "' member '" + m + "': width " + std::to_string(mw) +
                                  " cannot re-view the " + std::to_string(pw) + "-bit container (reinterpret_width needs divisibility)");
            if (mw != pw) glog::info("pool '" + p.name + "' member '" + m + "' re-views the " + std::to_string(pw) + "-bit container as " + std::to_string(mw) + "-bit");
        }
    }
    std::set<std::string> names;
    for (const auto& p : sp.params) if (!names.insert(p.name).second) throw parse_error("duplicate param '" + p.name + "'");
    for (const auto& t : sp.targets)
        if (t != "shared" && t != "python" && t != "tests" && t != "console" && t != "fileproc" && t != "socket")
            glog::warn("target '" + t + "' is not implemented, skipped");
}

// ------------------------------------------------------------------ emitters --
static std::string fill(std::string t, const std::vector<std::pair<std::string, std::string>>& kv) {
    for (const auto& [k, v] : kv) {
        size_t p = 0;
        while ((p = t.find(k, p)) != std::string::npos) { t.replace(p, k.size(), v); p += v.size(); }
    }
    return t;
}
static std::string modes_expr(const std::vector<std::string>& ml) {
    if (ml.empty()) return "gc::DefaultBitModes";
    std::string s = "gc::BitModeList<";
    for (size_t i = 0; i < ml.size(); ++i) { if (i) s += ", "; s += "gc::bitmode::size<" + std::to_string(width_bits(ml[i])) + ">"; }
    return s + ">";
}
static std::string grain_alias(const node& n, const std::string& tag) {
    if (n.grain.empty()) return {};
    std::string s = "using grain_" + tag + " = gc::GrainStore<";
    for (size_t i = 0; i < n.grain.size(); ++i) { if (i) s += ", "; s += "gc::GrayCodeStyle::" + gray_names().at(n.grain[i]); }
    return s + ">;";
}
static std::string op_type(const node& n, const std::string& tag) {
    const op_spec& o = registry().at(n.name);
    const std::string base = "gc::" + std::string(o.cpp);
    switch (o.k) {
    case kind::grain_op: case kind::bitwise_op:
        return base + "<" + (n.grain.empty() ? std::string{} : "grain_" + tag) + ">";
    case kind::mixer_pack: {
        std::string s = base + "<";
        for (size_t i = 0; i < n.mixers.size(); ++i) { if (i) s += ", "; s += "gc::" + mixer_names().at(n.mixers[i]); }
        return s + ">";
    }
    case kind::growth: { auto p = n.params.find("percent"); return base + "<" + (p == n.params.end() ? "25" : p->second) + ">"; }
    case kind::terminal: return base + "<>";
    default: return base;
    }
}
static void emit_alias(std::ostringstream& o, const std::string& alias, const pipeline_def& pipe, const std::string& prefix) {
    for (size_t i = 0; i < pipe.ops.size(); ++i) {
        auto a = grain_alias(pipe.ops[i], prefix + std::to_string(i));
        if (!a.empty()) o << a << "\n";
    }
    o << "using " << alias << " = gc::GeneticCipherT<" << modes_expr(pipe.modes) << ", " << width_expr(pipe.width) << ",\n";
    for (size_t i = 0; i < pipe.ops.size(); ++i) {
        o << "    " << op_type(pipe.ops[i], prefix + std::to_string(i));
        if (i + 1 < pipe.ops.size()) o << ",";
        o << "\n";
    }
    o << ">;\n";
}
static void emit_settings_fn(std::ostringstream& o, const std::string& fn, const std::map<std::string, std::string>& kv,
                             const std::string& parent, const pipeline_def* ops, const std::string& who) {
    o << "inline gc::EncryptionSettings " << fn << "() {\n";
    o << "    gc::EncryptionSettings s" << (parent.empty() ? ";" : " = " + parent + "();") << "\n";
    for (const auto& [k, v] : kv) {
        const setting_spec& s = settings_table().at(k);
        const std::string val = setting_value(s, k, v);
        if (s.effect == seffect::ignored) {
            glog::warn(who + ": setting '" + k + "' is accepted but not read by the header on the component path; ignored");
            o << "    // s." << s.field << " = " << val << ";  // not read by genetic_cipher.hpp here\n";
        } else if (s.effect == seffect::live) o << "    s." << s.field << " = " << val << ";\n";
    }
    if (ops) {
        std::map<std::string, std::string> applied;
        auto set = [&](const std::string& field, const std::string& val, const node& n) {
            auto it = applied.find(field);
            if (it != applied.end() && it->second != val)
                glog::warn(who + ": line " + std::to_string(n.line) + ": '" + n.name + "' sets " + field + "=" + val +
                           " but another stage set " + it->second + "; settings are global, last wins");
            applied[field] = val;
            o << "    s." << field << " = " << val << ";\n";
        };
        for (const auto& n : ops->ops) {
            auto r = n.params.find("rounds"); if (r != n.params.end() && n.name == "diffuse") set("diffusion_rounds", r->second, n);
            auto p = n.params.find("passes");
            if (p != n.params.end()) { if (n.name == "scatter") set("scatter_passes", p->second, n); if (n.name == "shuffle") set("shuffle_passes", p->second, n); }
            auto l = n.params.find("level"); if (l != n.params.end() && n.name.rfind("noise", 0) == 0) set("noise_level", l->second, n);
        }
    }
    o << "    return s;\n}\n\n";
}
static std::string setting_or(const spec& sp, const std::map<std::string, std::string>& kv, const std::string& k, const std::string& d) {
    auto i = kv.find(k); if (i != kv.end()) return i->second;
    auto j = sp.settings.find(k); return j != sp.settings.end() ? j->second : d;
}

static const std::map<std::string, std::string>& prng_types() {
    static const std::map<std::string, std::string> m = {
        {"CryptographicPRNG", ""}, {"GeneticPrng", "genetic_prng::GeneticPrng"},
        {"LegacyGeneticPrng", "genetic_prng::LegacyGeneticPrng"}, {"EnhancedPrng", "genetic_prng::EnhancedPrng"},
        {"ChaChaPrng", "genetic_prng::ChaChaPrng"}, {"UltimatePrng", "genetic_prng::UltimatePrng"}};
    return m;
}

static std::string emit_core(const spec& sp) {
    std::ostringstream o;
    o << sp.comment << "\n// Generated by gcgen. Internal core: do not edit.\n#pragma once\n";
    const auto pit = prng_types().find(sp.prng);
    if (pit == prng_types().end()) throw std::runtime_error("unsupported PRNG: " + sp.prng);
    const std::string selected = sp.prng == "CryptographicPRNG" ? "genetic_cipher::CryptographicPRNG"
                                                                : "genetic_cipher::SelectablePrng<" + pit->second + ">";
    o << "#include \"genetic_prng.hpp\"\n#include \"genetic_seed.hpp\"\n#include \"genetic_cipher_prng_adapter.hpp\"\n";
    o << "#define GENETIC_CIPHER_PRNG_TYPE " << selected << "\n#include \"genetic_cipher.hpp\"\n#undef GENETIC_CIPHER_PRNG_TYPE\n"
         "#include <algorithm>\n#include <array>\n#include <cstring>\n#include <map>\n#include <span>\n#include <stdexcept>\n"
         "#include <string>\n#include <string_view>\n#include <utility>\n#include <vector>\n\nnamespace gc = genetic_cipher;\n\n";
    o << "using selected_prng_t = " << selected << ";\n";
    for (const auto& l : sp.cpp) o << l << "\n";
    o << "\nnamespace " << sp.name << "_core {\n\n";

    emit_settings_fn(o, "base_settings", sp.settings, "", nullptr, "component settings");
    for (const auto& c : sp.ciphers) emit_settings_fn(o, c.name + "_settings", c.settings, "base_settings", &c.pipe, "cipher " + c.name);
    for (const auto& c : sp.ciphers) emit_alias(o, c.name + "_t", c.pipe, c.name + "_");
    emit_alias(o, "pipeline_t", sp.pipeline, "p_");
    emit_settings_fn(o, "pipeline_settings", {}, "base_settings", &sp.pipeline, "pipeline");

    // widths in play -> frame unit (whole elements AND whole bytes for every width)
    std::set<size_t> widths = {width_bits(sp.pipeline.width)};
    for (const auto& p : sp.pools) for (const auto& m : p.members)
        for (const auto& c : sp.ciphers) if (c.name == m) widths.insert(width_bits(c.pipe.width));
    size_t unit = 16;
    for (size_t w : widths) { const size_t need = w / std::gcd(w, size_t(8)); unit = std::lcm(unit, need); }

    bool aead = false;
    for (const auto& n : sp.pipeline.ops) if (n.name == "chacha_aead") aead = true;
    int aad_index = -1;
    if (aead) for (size_t i = 0; i < sp.params.size(); ++i)
        if (sp.params[i].name == "aad" && (sp.params[i].kind == "bytes" || sp.params[i].kind == "text")) aad_index = int(i);

    o << "template<size_t I> struct member;\n";
    for (size_t i = 0; i < sp.ciphers.size(); ++i) {
        const auto& c = sp.ciphers[i];
        o << "template<> struct member<" << i << "> {\n    using type = " << c.name << "_t;\n"
          << "    static inline const gc::BitMode mode = " << width_expr(c.pipe.width) << ";\n"
          << "    static gc::EncryptionSettings settings() { return " << c.name << "_settings(); }\n};\n";
    }
    o << "\ninline constexpr size_t kWidthBits = " << width_bits(sp.pipeline.width) << ";\n"
      << "inline constexpr size_t kUnitBytes = " << unit << ";\n"
      << "inline constexpr size_t kContainerChunk = " << setting_or(sp, {}, "container_chunk_size", "4096") << ";\n"
      << "inline constexpr size_t kHandshakeRounds = " << setting_or(sp, {}, "key_derivation_rounds", "10000") << ";\n"
      << "inline constexpr bool kHasAead = " << (aead ? "true" : "false") << ";\n"
      << "inline constexpr int kAadIndex = " << aad_index << ";\n"
      << "inline constexpr size_t kParamCount = " << sp.params.size() << ";\n";
    o << "inline constexpr const char* kParamName[] = {";
    for (size_t i = 0; i < sp.params.size(); ++i) { if (i) o << ", "; o << "\"" << sp.params[i].name << "\""; }
    if (sp.params.empty()) o << "\"\"";
    o << "};\ninline constexpr int kParamKind[] = {";
    static const std::map<std::string, int> kcode = {{"u64",0},{"u32",1},{"bool",2},{"text",3},{"bytes",4}};
    for (size_t i = 0; i < sp.params.size(); ++i) { if (i) o << ", "; o << kcode.at(sp.params[i].kind); }
    if (sp.params.empty()) o << "0";
    o << "};\ninline constexpr bool kParamRequired[] = {";
    for (size_t i = 0; i < sp.params.size(); ++i) { if (i) o << ", "; o << (sp.params[i].required ? "true" : "false"); }
    if (sp.params.empty()) o << "false";
    o << "};\n\ninline const char* params_schema() {\n    return R\"JSON([";
    for (size_t i = 0; i < sp.params.size(); ++i) {
        const auto& p = sp.params[i];
        if (i) o << ",";
        o << "{\"i\":" << i << ",\"name\":\"" << p.name << "\",\"kind\":\"" << p.kind << "\"";
        if (p.required) o << ",\"required\":true"; else o << ",\"default\":\"" << p.def << "\"";
        o << "}";
    }
    o << "])JSON\";\n}\n\ninline std::vector<uint8_t> default_param(size_t i) {\n    switch (i) {\n";
    for (size_t i = 0; i < sp.params.size(); ++i) {
        const auto& p = sp.params[i];
        o << "    case " << i << ": { ";
        if (p.kind == "u64" || p.kind == "u32") {
            const unsigned nb = p.kind == "u64" ? 8 : 4;
            o << "uint64_t v = uint64_t(" << (p.def.empty() ? "0" : p.def) << "ULL); std::vector<uint8_t> b(" << nb
              << "); for (unsigned k = 0; k < " << nb << "; ++k) b[k] = uint8_t(v >> (8 * k)); return b; }";
        } else if (p.kind == "bool") {
            o << "return std::vector<uint8_t>{uint8_t(" << ((p.def == "yes" || p.def == "true" || p.def == "1") ? 1 : 0) << ")}; }";
        } else o << "const std::string s = \"" << p.def << "\"; return std::vector<uint8_t>(s.begin(), s.end()); }";
        o << "\n";
    }
    o << "    default: return {};\n    }\n}\n";
    o << fill(kTplCoreHelpers, {{"@MODE@", width_expr(sp.pipeline.width)}});
    for (const auto& p : sp.pools) {
        o << "using pool_" << p.name << "_t = gc_pool_t<";
        for (size_t i = 0; i < p.members.size(); ++i) {
            size_t idx = 0; for (size_t k = 0; k < sp.ciphers.size(); ++k) if (sp.ciphers[k].name == p.members[i]) idx = k;
            if (i) o << ", "; o << idx;
        }
        o << ">;\n";
    }
    o << "\n} // namespace " << sp.name << "_core\n";
    return o.str();
}

static std::string emit_component(const spec& sp) {
    std::string names, sizes, cases;
    for (size_t i = 0; i < sp.pools.size(); ++i) {
        const auto& p = sp.pools[i];
        names += "    case " + std::to_string(i) + ": return \"" + p.name + "\";\n";
        sizes += "    case " + std::to_string(i) + ": return " + std::to_string(p.members.size()) + ";\n";
        auto csv = [](const auto& values) { std::string out = "{"; for (size_t j = 0; j < values.size(); ++j) { if (j) out += ","; out += std::to_string(values[j]); } return out + "}"; };
        const std::map<std::string, int> sel = {{"random",0},{"round_robin",1},{"shuffle_cycle",2},{"weighted_random",3},{"sequence",4}};
        const std::map<std::string, int> rot = {{"forward",0},{"reverse",1},{"ping_pong",2},{"random_permutation",3}};
        const std::map<std::string, int> trav = {{"select_one_leaf",0},{"all_leaves",1},{"depth_first",2},{"breadth_first",3}};
        const int scope = p.scope == "per_round" ? 1 : 0;
        cases += "        case " + std::to_string(i) + ": r = core::pool_run<core::pool_" + p.name + "_t>(k, seed, size_t(rounds), " +
                 std::to_string(p.lo) + ", " + std::to_string(p.hi) + ", " + std::to_string(sel.at(p.selection)) + ", " +
                 std::to_string(rot.at(p.rotation)) + ", " + std::to_string(trav.at(p.traversal)) + ", " + std::to_string(scope) + ", " +
                 csv(p.sequence) + ", " + csv(p.weights) + ", src, fwd); break;\n";
    }
    return sp.comment + "\n// Generated by gcgen: C ABI (v2). Do not edit.\n" +
           fill(kTplComponent, {{"@NAME@", sp.name}, {"@VERSION@", sp.version}, {"@PRNG@", sp.prng},
                                {"@POOL_COUNT@", std::to_string(sp.pools.size())}, {"@POOL_NAMES@", names},
                                {"@POOL_SIZES@", sizes}, {"@POOL_CASES@", cases}});
}
static std::string emit_loader(const spec& sp, const std::string& libfile, const std::string& fhash,
                               const std::string& phash, bool sealed) {
    return sp.comment + "\n// Generated by gcgen: loader for " + sp.name + "\n" +
           fill(kTplLoader, {{"@NAME@", sp.name}, {"@LIBFILE@", libfile}, {"@FILEHASH@", fhash},
                             {"@PLAINHASH@", phash}, {"@SEALED@", sealed ? "true" : "false"}});
}
static std::string emit_python(const spec& sp, const std::string& libfile, const std::string& fhash,
                               const std::string& phash, bool sealed) {
    std::string c = sp.comment;
    // '/* ... */' is not Python: emit the definition's comment as '#' lines
    std::string py; std::istringstream is(c); std::string l;
    while (std::getline(is, l)) py += "# " + l + "\n";
    return py + fill(kTplPython, {{"@LIBFILE@", libfile}, {"@FILEHASH@", fhash}, {"@PLAINHASH@", phash},
                                  {"@SEALED_PY@", sealed ? "True" : "False"}});
}
static std::string required_fn(const spec& sp) {
    std::ostringstream o;
    o << "template<class K> static void set_required(K& k) {\n";
    for (const auto& p : sp.params) {
        if (!p.required) continue;
        o << "    k.set_param(\"" << p.name << "\", ";
        if (p.kind == "u64") o << "uint64_t(1234)";
        else if (p.kind == "u32") o << "std::vector<uint8_t>{0xD2, 0x04, 0, 0}";
        else if (p.kind == "bool") o << "std::vector<uint8_t>{1}";
        else o << "std::string(\"required-value\")";
        o << ");\n";
    }
    o << "    (void)k;\n}\n";
    return o.str();
}
static std::string emit_tests(const spec& sp) { return fill(kTplTests, {{"@NAME@", sp.name}, {"@REQUIRED_FN@", required_fn(sp)}}); }
static std::string emit_console(const spec& sp) { return fill(kTplConsole, {{"@NAME@", sp.name}}); }
static std::string emit_files(const spec& sp) { return fill(kTplFiles, {{"@NAME@", sp.name}}); }
static std::string emit_socket(const spec& sp) { return fill(kTplSocket, {{"@NAME@", sp.name}, {"@NS@", sp.name + "_socket"}}); }
static std::string emit_socket_demo(const spec& sp) { return fill(kTplSocketDemo, {{"@NAME@", sp.name}, {"@NS@", sp.name + "_socket"}}); }

// -------------------------------------------------------------- build driver --
static std::string quote(const std::string& s) { return "\"" + s + "\""; }
static int run_tool(const std::string& cmd) {
    glog::tool("$ " + cmd);
    FILE* p = ::popen((cmd + " 2>&1").c_str(), "r");
    if (!p) { glog::error("cannot spawn tool"); return -1; }
    char line[4096];
    while (std::fgets(line, sizeof line, p)) {
        std::string s(line);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        if (!s.empty()) glog::tool(s);
    }
    const int st = ::pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static std::string bget(const spec& sp, const std::string& k, const std::string& d = {}) {
    auto i = sp.build.find(k); return (i == sp.build.end() || i->second.empty()) ? d : i->second[0];
}
static void write_text(const fs::path& p, const std::string& t) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p.string());
    f << t; glog::info("wrote " + p.string());
}
static std::vector<uint8_t> read_all(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p.string());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static bool want(const spec& sp, const std::string& t) { return std::find(sp.targets.begin(), sp.targets.end(), t) != sp.targets.end(); }

struct options { bool emit_only = false, run_tests = false, seal = false, keep_plain = false;
                 std::string key_env = "GC_LIBRARY_KEY", self_dir; std::vector<std::string> extra_include; };

static int build_all(spec& sp, const fs::path& root, const options& opt, const std::string& plat) {
    const std::string cxx = bget(sp, "cxx", "g++"), std_ = bget(sp, "std", "c++20"), optl = bget(sp, "opt", "2");
    std::string flags = " -std=" + std_ + " -O" + optl + " -fPIC";
    static const std::vector<std::string> none;
    auto vals = [&](const std::string& k) -> const std::vector<std::string>& { auto it = sp.build.find(k); return it == sp.build.end() ? none : it->second; };
    std::vector<std::string> includes = vals("include");
    for (const auto& d : opt.extra_include) includes.push_back(d);
    for (const auto& d : includes) flags += " -I" + quote(d);
    for (const auto& d : vals("define")) flags += " -D" + d;
    std::string libs;
    for (const auto& d : vals("libpath")) libs += " -L" + quote(d);
    for (const auto& d : vals("link")) libs += " -l" + d;
    // genetic_cipher.hpp includes pqc_crypto.hpp, so every component needs libcrypto.
    if (std::find(vals("link").begin(), vals("link").end(), "crypto") == vals("link").end()) {
        libs += " -lcrypto";
        glog::info("linking -lcrypto automatically (required by genetic_cipher.hpp)");
    }
    if (bget(sp, "static-runtime") == "yes") libs += " -static-libgcc -static-libstdc++";
    const std::string thread_lib = " -pthread";

    // The required headers must be on the include path, and the seed header must be
    // the one that has seed_wide support (older copies lack SeedMaterial).
    fs::path seed_h, seal_h;
    bool header_ok = false;
    for (const auto& d : includes) {
        std::ifstream h(fs::path(d) / "genetic_cipher.hpp");
        if (!h) continue;
        std::string all((std::istreambuf_iterator<char>(h)), std::istreambuf_iterator<char>());
        const bool others = fs::exists(fs::path(d) / "genetic_prng.hpp") && fs::exists(fs::path(d) / "genetic_cipher_prng_adapter.hpp") &&
                            fs::exists(fs::path(d) / "genetic_cipher_prng_interface.hpp") && fs::exists(fs::path(d) / "genetic_seed.hpp");
        if (all.find("is_pqc_terminal") != std::string::npos && all.find("seed_wide") != std::string::npos && others) {
            header_ok = true; seed_h = fs::path(d) / "genetic_seed.hpp";
        } else glog::error("headers in " + d + " are incomplete or too old (need is_pqc_terminal + seed_wide + prng/adapter/interface/seed)");
        std::ifstream i2(fs::path(d) / "genetic_cipher_prng_interface.hpp");
        std::string iface((std::istreambuf_iterator<char>(i2)), std::istreambuf_iterator<char>());
        if (iface.find("seed_wide") == std::string::npos) { glog::error("genetic_cipher_prng_interface.hpp lacks seed_wide: the header set will not compile"); header_ok = false; }
    }
    if (!header_ok) { glog::error("no usable genetic_cipher header set on the include path"); return 3; }
    for (const auto& d : includes) if (fs::exists(fs::path(d) / "gc_libseal.hpp")) seal_h = fs::path(d) / "gc_libseal.hpp";
    if (seal_h.empty() && !opt.self_dir.empty() && fs::exists(fs::path(opt.self_dir) / "gc_libseal.hpp")) seal_h = fs::path(opt.self_dir) / "gc_libseal.hpp";
    if (seal_h.empty() && fs::exists("gc_libseal.hpp")) seal_h = "gc_libseal.hpp";
    if (seal_h.empty()) { glog::error("gc_libseal.hpp not found (put it on an include path or beside gcgen)"); return 3; }

    std::string lib_key;
    if (opt.seal) {
        const char* k = std::getenv(opt.key_env.c_str());
        if (!k || !*k) { glog::error("--encrypt-library needs the key in $" + opt.key_env); return 3; }
        lib_key = k;
    }

    const fs::path dir = root / sp.name / plat;
    fs::create_directories(dir);
    fs::copy_file(seed_h, dir / "genetic_seed.hpp", fs::copy_options::overwrite_existing);
    fs::copy_file(seal_h, dir / "gc_libseal.hpp", fs::copy_options::overwrite_existing);

    const std::string plain_lib = "lib" + sp.name +
#if defined(__APPLE__)
        ".dylib";
    const std::string shared = " -dynamiclib";
#else
        ".so";
    const std::string shared = " -shared";
#endif
    const std::string libfile = opt.seal ? plain_lib + ".gcs" : plain_lib;

    write_text(dir / (sp.name + "_core.hpp"), emit_core(sp));
    write_text(dir / (sp.name + "_component.cpp"), emit_component(sp));
    write_text(dir / (sp.name + "_loader.hpp"), emit_loader(sp, libfile, std::string(64, '0'), std::string(64, '0'), opt.seal));
    if (want(sp, "tests")) write_text(dir / (sp.name + "_tests.cpp"), emit_tests(sp));
    if (want(sp, "console")) write_text(dir / (sp.name + "_console.cpp"), emit_console(sp));
    if (want(sp, "fileproc")) write_text(dir / (sp.name + "_files.cpp"), emit_files(sp));
    if (want(sp, "socket")) {
        write_text(dir / (sp.name + "_socket.hpp"), emit_socket(sp));
        write_text(dir / (sp.name + "_socket_demo.cpp"), emit_socket_demo(sp));
    }
    if (want(sp, "python")) write_text(dir / (sp.name + ".py"), emit_python(sp, libfile, std::string(64, '0'), std::string(64, '0'), opt.seal));
    if (opt.emit_only) { glog::info("emit-only: stopping before compilation"); return 0; }

    const fs::path plain_path = dir / plain_lib;
    if (run_tool(cxx + flags + shared + " " + quote((dir / (sp.name + "_component.cpp")).string()) + " -I" + quote(dir.string()) +
                 " -o " + quote(plain_path.string()) + libs + thread_lib) != 0) { glog::error("component build failed"); return 4; }
    glog::info("built " + plain_path.string());

    const auto plain_bytes = read_all(plain_path);
    const std::string plain_hash = gc_libseal::hash_hex(plain_bytes);
    std::string file_hash = plain_hash;
    if (opt.seal) {
        const auto blob = gc_libseal::seal(plain_bytes, lib_key);
        file_hash = gc_libseal::hash_hex(blob);
        { std::ofstream f(dir / libfile, std::ios::binary); f.write(reinterpret_cast<const char*>(blob.data()), std::streamsize(blob.size())); }
        if (!opt.keep_plain) fs::remove(plain_path);
        glog::info("sealed " + (dir / libfile).string() + " (plaintext " + (opt.keep_plain ? "kept" : "removed") + ")");
    }
    glog::info("plain hash " + plain_hash);
    if (opt.seal) glog::info("file hash  " + file_hash);
    write_text(dir / (sp.name + "_loader.hpp"), emit_loader(sp, libfile, file_hash, plain_hash, opt.seal));
    if (want(sp, "python")) write_text(dir / (sp.name + ".py"), emit_python(sp, libfile, file_hash, plain_hash, opt.seal));

    const std::string exe_flags = flags + " -I" + quote(dir.string());
    auto exe = [&](const std::string& src, const std::string& out, const std::string& extra) {
        return run_tool(cxx + exe_flags + " " + quote((dir / src).string()) + " -o " + quote((dir / out).string()) + extra);
    };
    if (want(sp, "tests")) {
        if (exe(sp.name + "_tests.cpp", sp.name + "_tests", " -ldl") != 0) { glog::error("harness build failed"); return 5; }
        if (opt.run_tests) {
            glog::info("running harness");
            if (run_tool(quote((dir / (sp.name + "_tests")).string()) + " " + quote((dir / libfile).string()) + " " +
                         quote((dir / (sp.name + "_stats.jsonl")).string())) != 0) { glog::error("harness reported failures"); return 6; }
        }
    }
    if (want(sp, "console") && exe(sp.name + "_console.cpp", sp.name + "_console", " -ldl") != 0) { glog::error("console build failed"); return 5; }
    if (want(sp, "fileproc") && exe(sp.name + "_files.cpp", sp.name + "_files", libs + thread_lib) != 0) { glog::error("file processor build failed"); return 5; }
    if (want(sp, "socket") && exe(sp.name + "_socket_demo.cpp", sp.name + "_socket_demo", libs + thread_lib) != 0) { glog::error("socket demo build failed"); return 5; }
    return 0;
}

// ---------------------------------------------------------------------- CLI --
static void usage() {
    std::cout <<
    "gcgen: genetic_cipher component generator (v2)\n"
    "  --input FILE        .gc definition\n"
    "  --pipeline TEXT     inline definition\n"
    "  --out DIR           output root (default ./build)\n"
    "  --include DIR       add an include path (headers + gc_libseal.hpp)\n"
    "  --log FILE          append log\n"
    "  --platform NAME     output subdirectory label\n"
    "  --prng NAME         CryptographicPRNG (default), GeneticPrng, LegacyGeneticPrng, EnhancedPrng, ChaChaPrng, UltimatePrng\n"
    "  --target NAME       override targets (repeatable): shared python tests console fileproc socket\n"
    "  --encrypt-library   seal the built library; key from $GC_LIBRARY_KEY (see --lib-key-env)\n"
    "  --lib-key-env VAR   environment variable holding the library key\n"
    "  --keep-plain        keep the unsealed library next to the sealed one\n"
    "  --emit-only         generate sources only\n"
    "  --run-tests         build and run the harness\n"
    "  --verbose           echo compiler output\n";
}
int main(int argc, char** argv) {
    std::string input, inline_text, logfile, plat, prng_override;
    fs::path root = "build"; options opt; std::vector<std::string> targets;
    opt.self_dir = fs::path(argv[0]).parent_path().string();
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : std::string{}; };
        if (a == "--input") input = next();
        else if (a == "--pipeline") inline_text = next();
        else if (a == "--out") root = next();
        else if (a == "--include") opt.extra_include.push_back(next());
        else if (a == "--log") logfile = next();
        else if (a == "--platform") plat = next();
        else if (a == "--prng") prng_override = next();
        else if (a == "--target") targets.push_back(next());
        else if (a == "--encrypt-library") opt.seal = true;
        else if (a == "--lib-key-env") opt.key_env = next();
        else if (a == "--keep-plain") opt.keep_plain = true;
        else if (a == "--emit-only") opt.emit_only = true;
        else if (a == "--run-tests") opt.run_tests = true;
        else if (a == "--verbose") glog::verbose = true;
        else if (a == "--help" || a == "-h") { usage(); return 0; }
        else { std::cerr << "unknown option: " << a << "\n"; usage(); return 2; }
    }
    if (!logfile.empty()) glog::sink.open(logfile, std::ios::app);
    if (plat.empty()) {
#if defined(__APPLE__)
        plat = "macos";
#else
        plat = "linux";
#endif
    }
    try {
        std::string text;
        if (!inline_text.empty()) text = inline_text;
        else if (!input.empty()) {
            std::ifstream f(input);
            if (!f) throw std::runtime_error("cannot open " + input);
            text.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        } else { usage(); return 2; }
        spec sp = parse(text);
        if (!prng_override.empty()) sp.prng = prng_override;
        if (!prng_types().count(sp.prng)) throw std::runtime_error("unknown PRNG '" + sp.prng + "' (see --help)");
        if (!targets.empty()) sp.targets = targets;
        if (bget(sp, "encrypt-library") == "yes") opt.seal = true;
        validate(sp);
        glog::info("component '" + sp.name + "' v" + sp.version + ", width " + std::to_string(width_bits(sp.pipeline.width)) + " bits, " +
                   std::to_string(sp.pipeline.ops.size()) + " stages, " + std::to_string(sp.ciphers.size()) + " ciphers, " +
                   std::to_string(sp.pools.size()) + " pools, " + std::to_string(sp.params.size()) + " params, PRNG " + sp.prng +
                   (sp.prng == "CryptographicPRNG" ? " (default)" : " (experimental; not a CSPRNG)") + (opt.seal ? ", sealed" : ""));
        return build_all(sp, root, opt, plat);
    } catch (const std::exception& e) { glog::error(e.what()); return 1; }
}
