// gcgen.cpp — genetic_cipher component generator.
// Single translation unit, standard library only.
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// ------------------------------------------------------------------ logging --
namespace log {
enum class level { info, warn, error, tool };
static std::ofstream sink;
static bool verbose = false;
static const char* tag(level l) {
    switch (l) { case level::info: return "INFO"; case level::warn: return "WARN";
                 case level::error: return "ERR "; default: return "TOOL"; }
}
static void emit(level l, const std::string& m) {
    if (l == level::tool && !verbose) { if (sink.is_open()) sink << m << "\n"; return; }
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char s[32]; std::strftime(s, sizeof s, "%H:%M:%S", std::localtime(&t));
    std::string line = std::string("[") + s + "] " + tag(l) + "  " + m;
    std::cout << line << "\n";
    if (sink.is_open()) { sink << line << "\n"; sink.flush(); }
}
static void info(const std::string& m){ emit(level::info,m); }
static void warn(const std::string& m){ emit(level::warn,m); }
static void error(const std::string& m){ emit(level::error,m); }
static void tool(const std::string& m){ emit(level::tool,m); }
}

// ------------------------------------------------------------------- sha256 --
static const char* kSha256Source = R"(
struct gc_sha256 {
    uint32_t h[8]; uint64_t len=0; uint8_t buf[64]; size_t n=0;
    static uint32_t ror(uint32_t x,int k){ return (x>>k)|(x<<(32-k)); }
    gc_sha256(){ const uint32_t i[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; for(int k=0;k<8;++k) h[k]=i[k]; }
    void block(const uint8_t* p){
        static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for(int i=0;i<16;++i) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|
                                   (uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
        for(int i=16;i<64;++i){ uint32_t s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;++i){ uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25);
            uint32_t ch=(e&f)^(~e&g); uint32_t t1=hh+S1+ch+K[i]+w[i];
            uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+mj; hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const uint8_t* p,size_t k){ len+=k;
        while(k){ size_t t=std::min(k,size_t(64)-n); std::memcpy(buf+n,p,t);
                  n+=t;p+=t;k-=t; if(n==64){block(buf);n=0;} } }
    std::string hex(){ uint64_t bits=len*8; uint8_t pad[72]; size_t pl=0; pad[pl++]=0x80;
        while((len+pl)%64!=56) pad[pl++]=0;
        for(int i=7;i>=0;--i) pad[pl++]=uint8_t(bits>>(i*8));
        update(pad,pl); char o[65];
        for(int i=0;i<8;++i) std::snprintf(o+i*8,9,"%08x",h[i]);
        return std::string(o,64); }
};
)";

struct sha_host {
    uint32_t h[8]; uint64_t len=0; uint8_t buf[64]; size_t n=0;
    static uint32_t ror(uint32_t x,int k){ return (x>>k)|(x<<(32-k)); }
    sha_host(){ const uint32_t i[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; for(int k=0;k<8;++k) h[k]=i[k]; }
    void block(const uint8_t* p){
        static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for(int i=0;i<16;++i) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|
                                   (uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
        for(int i=16;i<64;++i){ uint32_t s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;++i){ uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25);
            uint32_t ch=(e&f)^(~e&g); uint32_t t1=hh+S1+ch+K[i]+w[i];
            uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+mj; hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const uint8_t* p,size_t k){ len+=k;
        while(k){ size_t t=std::min(k,size_t(64)-n); std::memcpy(buf+n,p,t);
                  n+=t;p+=t;k-=t; if(n==64){block(buf);n=0;} } }
    std::string hex(){ uint64_t bits=len*8; uint8_t pad[72]; size_t pl=0; pad[pl++]=0x80;
        while((len+pl)%64!=56) pad[pl++]=0;
        for(int i=7;i>=0;--i) pad[pl++]=uint8_t(bits>>(i*8));
        update(pad,pl); char o[65];
        for(int i=0;i<8;++i) std::snprintf(o+i*8,9,"%08x",h[i]);
        return std::string(o,64); }
};
static std::string sha256_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary); if (!f) return {};
    sha_host h; std::vector<char> b(65536);
    while (f.read(b.data(), b.size()) || f.gcount() > 0)
        h.update(reinterpret_cast<const uint8_t*>(b.data()), size_t(f.gcount()));
    return h.hex();
}

// ----------------------------------------------------------------- registry --
enum class kind { grain_op, bitwise_op, mixer_pack, mode_op, plain_op, shape_op, terminal, growth };
struct op_spec { kind k; const char* cpp; bool grain=false; bool mixers=false;
                 size_t min_bits=1; bool even_bits=false; };

static const std::map<std::string, op_spec>& registry() {
    static const std::map<std::string, op_spec> r = {
    {"scatter",{kind::grain_op,"Scatter",true}},
    {"shuffle",{kind::grain_op,"Shuffle",true}},
    {"diffuse",{kind::grain_op,"Diffuse",true}},
    {"mix",{kind::grain_op,"Mix",true}},
    {"mix_rotate_xor",{kind::grain_op,"MixRotateXor",true,false,2}},
    {"hash_chain_mixer",{kind::grain_op,"HashChainMixer",true}},
    {"permute",{kind::grain_op,"Permute",true}},
    {"rotate",{kind::grain_op,"Rotate",true}},
    {"flip",{kind::grain_op,"Flip",true}},
    {"swap",{kind::grain_op,"Swap",true}},
    {"buffer_bitwise",{kind::grain_op,"BufferBitwiseTransform",true}},
    {"buffer_bitwise128",{kind::grain_op,"BufferBitwiseTransform128",true,false,128}},
    {"radix_dictionary",{kind::grain_op,"RadixDictionaryTransform",true}},
    {"arith_negate",{kind::grain_op,"ArithmeticNegate",true}},
    {"arith_add",{kind::grain_op,"ArithmeticAdd",true}},
    {"arith_sub",{kind::grain_op,"ArithmeticSub",true}},
    {"arith_mul",{kind::grain_op,"ArithmeticMul",true}},
    {"arith_div",{kind::grain_op,"ArithmeticDiv",true}},
    {"byte_swap",{kind::grain_op,"ByteSwap",true,false,16}},
    {"byte_reverse",{kind::grain_op,"ByteReverse",true,false,8}},
    {"byte_rotate",{kind::grain_op,"ByteRotate",true,false,16}},
    {"word_swap",{kind::grain_op,"WordSwap",true,false,32,true}},
    {"word_mix",{kind::grain_op,"WordMix",true,false,32,true}},
    {"xorshift",{kind::grain_op,"TransformXorShift",true}},
    {"chacha_legacy",{kind::grain_op,"TransformChaCha",true}},
    {"sbox",{kind::grain_op,"TransformSbox",true}},
    {"chunk_permute",{kind::grain_op,"ChunkPermute",true}},
    {"chunk_cascade",{kind::grain_op,"ChunkCascade",true}},
    {"cascade",{kind::grain_op,"Cascade",true}},
    {"spiral",{kind::grain_op,"Spiral",true}},
    {"interleave",{kind::grain_op,"Interleave",true}},
    {"entangle",{kind::grain_op,"Entangle",true}},
    {"fractal_permute",{kind::grain_op,"FractalPermute",true}},
    {"not",{kind::bitwise_op,"BitwiseNot"}},
    {"rotl",{kind::bitwise_op,"BitwiseRotL"}},
    {"rotr",{kind::bitwise_op,"BitwiseRotR"}},
    {"reverse",{kind::bitwise_op,"BitwiseReverse"}},
    {"swap_nibbles",{kind::bitwise_op,"BitwiseSwapNibbles"}},
    {"gray",{kind::bitwise_op,"BitwiseGrayCode"}},
    {"xor",{kind::bitwise_op,"BitwiseXor"}},
    {"and",{kind::bitwise_op,"BitwiseAnd"}},
    {"or",{kind::bitwise_op,"BitwiseOr"}},
    {"avalanche",{kind::mixer_pack,"Avalanche",false,true}},
    {"chaos_inject",{kind::mixer_pack,"ChaosInject",false,true}},
    {"buffer_mixer",{kind::mixer_pack,"BufferMixer",false,true}},
    {"dual_block_weave",{kind::mixer_pack,"DualBlockWeave",false,true}},
    {"instruction_cascade",{kind::mixer_pack,"InstructionCascade",false,true}},
    {"state_machine_mix",{kind::mixer_pack,"StateMachineMix",false,true}},
    {"loop_fusion",{kind::mixer_pack,"LoopFusion",false,true}},
    {"block_resonance",{kind::mixer_pack,"BlockResonance",false,true}},
    {"push_mode",{kind::mode_op,"PushMode"}},
    {"pop_mode",{kind::mode_op,"PopMode"}},
    {"switch_mode",{kind::mode_op,"SwitchMode"}},
    {"mode_cycle",{kind::mode_op,"ModeCycle"}},
    {"mode_feedback",{kind::mode_op,"ModeFeedback"}},
    {"parallel_scatter",{kind::plain_op,"ParallelScatter"}},
    {"parallel_shuffle",{kind::plain_op,"ParallelShuffle"}},
    {"parallel_diffuse",{kind::plain_op,"ParallelDiffuse"}},
    {"noise_white",{kind::plain_op,"NoiseWhite"}},
    {"noise_pink",{kind::plain_op,"NoisePink"}},
    {"noise_brown",{kind::plain_op,"NoiseBrown"}},
    {"noise_gaussian",{kind::plain_op,"NoiseGaussian"}},
    {"noise_impulse",{kind::plain_op,"NoiseImpulse"}},
    {"noise_quantum",{kind::plain_op,"NoiseQuantum"}},
    {"noise_adaptive",{kind::plain_op,"NoiseAdaptive"}},
    {"noise_structured",{kind::plain_op,"NoiseStructured"}},
    {"noise_chaotic",{kind::plain_op,"NoiseChaotic"}},
    {"spiral_transform",{kind::plain_op,"SpiralTransform"}},
    {"voronoi_transform",{kind::plain_op,"VoronoiTransform"}},
    {"fractal_transform",{kind::plain_op,"FractalTransform"}},
    {"mobius_transform",{kind::plain_op,"MobiusTransform"}},
    {"hyperbolic_transform",{kind::plain_op,"HyperbolicTransform"}},
    {"nested_subdivide",{kind::plain_op,"NestedSubdivide"}},
    {"strip_band_weave",{kind::plain_op,"StripBandWeave"}},
    {"square",{kind::shape_op,"SquareTransform"}},
    {"circle",{kind::shape_op,"CircleTransform"}},
    {"triangle",{kind::shape_op,"TriangleTransform"}},
    {"pentagon",{kind::shape_op,"PentagonTransform"}},
    {"hexagon",{kind::shape_op,"HexagonTransform"}},
    {"octagon",{kind::shape_op,"OctagonTransform"}},
    {"modexp",{kind::shape_op,"ModExpTransform",false,false,4}},
    {"discretelog",{kind::shape_op,"DiscreteLogTransform",false,false,4}},
    {"prime_index",{kind::shape_op,"PrimeIndexPermute"}},
    {"prime_cascade",{kind::shape_op,"PrimeFactorCascade"}},
    {"continued_fraction",{kind::shape_op,"ContinuedFractionTransform"}},
    {"stern_brocot",{kind::shape_op,"SternBrocotPermute"}},
    {"pqc",{kind::terminal,"TransformPQC"}},
    {"chacha_aead",{kind::terminal,"TransformChaCha20Poly1305"}},
    {"stealth_growth",{kind::growth,"StealthGrowth"}},
    };
    return r;
}
static const std::map<std::string,std::string>& mixer_names() {
    static const std::map<std::string,std::string> m =
        {{"xor","MixerXor"},{"add","MixerAdd"},{"rotate","MixerRotate"},{"multiply","MixerMultiply"}};
    return m;
}
static const std::map<std::string,std::string>& gray_names() {
    static const std::map<std::string,std::string> g =
        {{"standard","Standard"},{"shifted","Shifted"},{"left","Left"},
         {"split","Split"},{"rotated","Rotated"}};
    return g;
}

// ----------------------------------------------------------------- settings --
enum class sval { integer, real, boolean, access };
enum class seffect { inert, pipeline, io };
struct setting_spec { const char* field; sval type; seffect effect; };
static const std::map<std::string, setting_spec>& settings_table() {
    static const std::map<std::string, setting_spec> t = {
    {"scatter_passes",{"scatter_passes",sval::integer,seffect::pipeline}},
    {"shuffle_passes",{"shuffle_passes",sval::integer,seffect::pipeline}},
    {"diffusion_rounds",{"diffusion_rounds",sval::integer,seffect::pipeline}},
    {"noise_level",{"noise_level",sval::real,seffect::pipeline}},
    {"enable_rotation",{"enable_rotation",sval::boolean,seffect::pipeline}},
    {"enable_flip",{"enable_flip",sval::boolean,seffect::pipeline}},
    {"parallel_threads",{"parallel_threads",sval::integer,seffect::pipeline}},
    {"minimum_encrypted_size",{"minimum_encrypted_size",sval::integer,seffect::pipeline}},
    {"shape_coverage",{"shape_distribution.coverage_percentage",sval::real,seffect::pipeline}},
    {"shape_subdivision",{"shape_distribution.subdivision_percentage",sval::real,seffect::pipeline}},
    {"shape_min_size",{"shape_distribution.min_subdivision_size",sval::integer,seffect::pipeline}},
    {"shape_max_size",{"shape_distribution.max_subdivision_size",sval::integer,seffect::pipeline}},
    {"shape_recursive",{"shape_distribution.recursive_subdivisions",sval::boolean,seffect::pipeline}},
    {"shape_depth",{"shape_distribution.recursion_depth",sval::integer,seffect::pipeline}},
    {"chunk_size",{"chunk_size",sval::integer,seffect::io}},
    {"file_access_mode",{"file_access_mode",sval::access,seffect::io}},
    {"window_size",{"window_size",sval::integer,seffect::inert}},
    {"stream_buffer_size",{"stream_buffer_size",sval::integer,seffect::inert}},
    {"read_buffer_size",{"read_buffer_size",sval::integer,seffect::inert}},
    {"container_chunk_size",{"container_chunk_size",sval::integer,seffect::inert}},
    {"key_derivation_rounds",{"key_derivation_rounds",sval::integer,seffect::inert}},
    {"preserve_timestamps",{"preserve_timestamps",sval::boolean,seffect::inert}},
    {"enable_avalanche_boost",{"enable_avalanche_boost",sval::boolean,seffect::inert}},
    {"delete_input_after_encryption",{"delete_input_after_encryption",sval::boolean,seffect::inert}},
    {"enable_3d_shapes",{"enable_3d_shapes",sval::boolean,seffect::inert}},
    {"enable_adaptive_shapes",{"enable_adaptive_shapes",sval::boolean,seffect::inert}},
    {"enable_adaptive_noise",{"enable_adaptive_noise",sval::boolean,seffect::inert}},
    {"enable_white_noise",{"enable_white_noise",sval::boolean,seffect::inert}},
    {"enable_pink_noise",{"enable_pink_noise",sval::boolean,seffect::inert}},
    {"enable_brown_noise",{"enable_brown_noise",sval::boolean,seffect::inert}},
    {"enable_gaussian_noise",{"enable_gaussian_noise",sval::boolean,seffect::inert}},
    {"enable_impulse_noise",{"enable_impulse_noise",sval::boolean,seffect::inert}},
    {"enable_quantum_noise",{"enable_quantum_noise",sval::boolean,seffect::inert}},
    };
    return t;
}

// ----------------------------------------------------------------------- IR --
struct node { std::string name; std::vector<std::string> grain, mixers;
              std::map<std::string,std::string> params; size_t line=0; };
struct pipeline_def { std::string width="byte"; std::vector<std::string> modes;
                      std::vector<node> ops; };
struct cipher_def { std::string name; pipeline_def pipe;
                    std::map<std::string,std::string> settings; };
struct pool_def { std::string name, seed="0x9E3779B97F4A7C15";
                  size_t lo=1, hi=4; std::vector<std::string> members; size_t line=0; };
struct param_def { std::string name, kind, def; bool required=false; };
struct spec {
    std::string comment, name="component", version="1.0.0", abi="1", prng="CryptographicPRNG";
    std::map<std::string,std::string> settings;
    std::map<std::string,std::vector<std::string>> build;
    std::vector<std::string> targets, cpp;
    std::vector<param_def> params;
    pipeline_def pipeline;
    std::vector<cipher_def> ciphers;
    std::vector<pool_def> pools;
};

static size_t width_bits(const std::string& w) {
    static const std::map<std::string,size_t> n =
        {{"bit1",1},{"bit2",2},{"bit3",3},{"nibble",4},{"bit5",5},{"bit6",6},
         {"byte",8},{"word16",16},{"word32",32},{"word64",64},{"block",128}};
    auto i=n.find(w); if(i!=n.end()) return i->second;
    try { return size_t(std::stoul(w)); } catch(...) { return 0; }
}
static std::string width_expr(const std::string& w) {
    static const std::map<std::string,std::string> n =
        {{"bit1","BIT_1"},{"bit2","BIT_2"},{"bit3","BIT_3"},{"nibble","NIBBLE"},
         {"bit5","BIT_5"},{"bit6","BIT_6"},{"byte","BYTE"},{"word16","WORD16"},
         {"word32","WORD32"},{"word64","WORD64"},{"block","BLOCK"}};
    auto i=n.find(w);
    if(i!=n.end()) return "gc::BitMode::"+i->second;
    return "gc::make_bit_mode("+std::to_string(width_bits(w))+")";
}

// ------------------------------------------------------------------- parser --
struct parse_error : std::runtime_error { using std::runtime_error::runtime_error; };
static std::string trim(const std::string& s){
    size_t a=s.find_first_not_of(" \r"); if(a==std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(" \r")-a+1);
}
static std::vector<std::string> split_ws(const std::string& s){
    std::vector<std::string> o; std::istringstream is(s); std::string t;
    while(is>>t) o.push_back(t); return o;
}
static constexpr size_t kNoOp = static_cast<size_t>(-1);

static spec parse(const std::string& text) {
    spec sp;
    size_t open=text.find("/*"), lead=text.find_first_not_of(" \t\r\n");
    if(open==std::string::npos || lead!=open)
        throw parse_error("line 1: a /* ... */ comment block is required at the top");
    size_t close=text.find("*/",open);
    if(close==std::string::npos) throw parse_error("unterminated comment block");
    sp.comment=text.substr(open, close+2-open);

    std::istringstream is(text.substr(close+2));
    std::string raw; size_t lineno=1;
    for(char c:sp.comment) if(c=='\n') ++lineno;

    // Frames carry an INDEX, not a pointer: a growing vector would invalidate it.
    struct frame { size_t indent; std::string section; size_t op; };
    std::vector<frame> stack;
    bool in_cpp=false; size_t cpp_indent=0;

    while(std::getline(is,raw)) {
        ++lineno;
        if(raw.find('\t')!=std::string::npos)
            throw parse_error("line "+std::to_string(lineno)+": tabs are not allowed");
        std::string body=trim(raw);
        if(body.empty()||body[0]=='#') continue;
        size_t indent=raw.find_first_not_of(' ');

        if(in_cpp){
            if(indent>cpp_indent){ sp.cpp.push_back(raw.substr(cpp_indent+4)); continue; }
            in_cpp=false;
        }
        while(!stack.empty() && indent<=stack.back().indent) stack.pop_back();
        auto w=split_ws(body);
        const std::string head=w[0];
        std::string section = stack.empty()? "" : stack.back().section;
        auto err=[&](const std::string& m)->parse_error{
            return parse_error("line "+std::to_string(lineno)+": "+m); };

        if(indent==0){
            if(head=="component"){
                if(w.size()<2) throw err("component needs a name");
                sp.name=w[1]; stack.push_back({0,"component",kNoOp});
            } else if(head=="cipher"){
                if(w.size()<2) throw err("cipher needs a name");
                sp.ciphers.push_back({w[1],{},
                    {}});
                sp.ciphers.back().pipe.ops.reserve(64);
                stack.push_back({0,"cipher",kNoOp});
            } else if(head=="pool"){
                if(w.size()<2) throw err("pool needs a name");
                sp.pools.push_back({w[1],"0x9E3779B97F4A7C15",1,4,{},lineno});
                stack.push_back({0,"pool",kNoOp});
            } else if(head=="build"||head=="targets"||head=="declares"||
                      head=="settings"||head=="params"){
                stack.push_back({0,head,kNoOp});
            } else if(head=="pipeline"){
                sp.pipeline.ops.reserve(128);
                stack.push_back({0,"pipeline",kNoOp});
            } else throw err("unknown section '"+head+"'");
            continue;
        }
        if(section=="component"){
            if(head=="width"||head=="modes")
                throw err("'"+head+"' moved into the pipeline section");
            if(w.size()<2) throw err("expected key value");
            if(head=="version") sp.version=w[1];
            else if(head=="abi") sp.abi=w[1];
            else if(head=="prng") sp.prng=w[1];
            else throw err("unknown component key '"+head+"'");
        } else if(section=="build"){
            if(w.size()<2) throw err("expected key value");
            sp.build[head].assign(w.begin()+1,w.end());
        } else if(section=="targets"){
            sp.targets.push_back(head);
        } else if(section=="settings"){
            if(w.size()<2) throw err("expected key value");
            sp.settings[head]=w[1];
        } else if(section=="params"){
            if(w.size()<2) throw err("param needs a name and kind");
            param_def p; p.name=w[0]; p.kind=w[1];
            static const std::set<std::string> kinds={"u64","u32","bool","text","bytes"};
            if(!kinds.count(p.kind)) throw err("unknown param kind '"+p.kind+"'");
            if(w.size()>=3 && w[2]=="required") p.required=true;
            else if(w.size()>=4 && w[2]=="default") p.def=w[3];
            else if(w.size()>=3) throw err("expected 'required' or 'default <value>'");
            else p.def=(p.kind=="text"||p.kind=="bytes")?"":"0";
            sp.params.push_back(p);
        } else if(section=="declares"){
            if(head!="cpp") throw err("expected 'cpp'");
            in_cpp=true; cpp_indent=indent;
        } else if(section=="cipher"){
            if(head=="settings") stack.push_back({indent,"csettings",kNoOp});
            else if(head=="pipeline"){
                sp.ciphers.back().pipe.ops.reserve(64);
                stack.push_back({indent,"cpipeline",kNoOp});
            } else throw err("unknown cipher key '"+head+"'");
        } else if(section=="csettings"){
            if(w.size()<2) throw err("expected key value");
            sp.ciphers.back().settings[head]=w[1];
        } else if(section=="pool"){
            if(head=="seed"){ if(w.size()<2) throw err("seed needs a value"); sp.pools.back().seed=w[1]; }
            else if(head=="run"){
                if(w.size()<3) throw err("run needs min and max");
                sp.pools.back().lo=size_t(std::stoul(w[1]));
                sp.pools.back().hi=size_t(std::stoul(w[2]));
            } else if(head=="member"){
                if(w.size()<2) throw err("member needs a cipher name");
                sp.pools.back().members.push_back(w[1]);
            } else throw err("unknown pool key '"+head+"'");
        } else if(section=="pipeline"||section=="cpipeline"){
            pipeline_def& pipe = (section=="cpipeline") ? sp.ciphers.back().pipe : sp.pipeline;
            const size_t parent = stack.back().op;
            if(parent!=kNoOp && indent>stack.back().indent){
                node& n = pipe.ops[parent];
                if(head=="grain") n.grain.assign(w.begin()+1,w.end());
                else if(head=="mixers") n.mixers.assign(w.begin()+1,w.end());
                else if(w.size()>=2) n.params[head]=w[1];
                else throw err("bad parameter");
            } else if(head=="width"){
                if(w.size()<2) throw err("width needs a value");
                pipe.width=w[1];
            } else if(head=="modes"){
                if(w.size()<2) throw err("modes needs at least one width");
                pipe.modes.assign(w.begin()+1,w.end());
            } else {
                pipe.ops.push_back({head,{},{},{},lineno});
                stack.push_back({indent,section,pipe.ops.size()-1});
            }
        } else throw err("stray indented line");
    }
    return sp;
}

// ---------------------------------------------------------------- validator --
static std::string setting_value(const setting_spec& s, const std::string& v) {
    switch (s.type) {
    case sval::boolean:
        if(v=="yes"||v=="true"||v=="1") return "true";
        if(v=="no"||v=="false"||v=="0") return "false";
        throw parse_error("setting expects yes/no, got '"+v+"'");
    case sval::access: {
        static const std::map<std::string,std::string> m =
            {{"sequential","SEQUENTIAL"},{"interleaved","INTERLEAVED"},
             {"random","RANDOM_CHUNK"},{"priority","PRIORITY_BASED"}};
        auto i=m.find(v);
        if(i==m.end()) throw parse_error("unknown file_access_mode '"+v+"'");
        return "gc::FileAccessMode::"+i->second;
    }
    case sval::real: {
        char* e=nullptr; double d=std::strtod(v.c_str(),&e);
        if(!e||*e) throw parse_error("setting expects a number, got '"+v+"'");
        if(d<0) throw parse_error("setting must be non-negative: '"+v+"'");
        return v;
    }
    default: {
        char* e=nullptr; long long n=std::strtoll(v.c_str(),&e,0);
        if(!e||*e) throw parse_error("setting expects an integer, got '"+v+"'");
        if(n<0) throw parse_error("setting must be non-negative: '"+v+"'");
        return std::to_string(n);
    }
    }
}
static void validate_settings(const std::map<std::string,std::string>& kv) {
    for (const auto& [k,v] : kv) {
        auto i=settings_table().find(k);
        if(i==settings_table().end()) throw parse_error("unknown setting '"+k+"'");
        (void)setting_value(i->second, v);
    }
    auto mn=kv.find("shape_min_size"), mx=kv.find("shape_max_size");
    if(mn!=kv.end() && std::stoll(mn->second)<2)
        throw parse_error("shape_min_size must be >= 2");
    if(mn!=kv.end() && mx!=kv.end() && std::stoll(mx->second)<std::stoll(mn->second))
        throw parse_error("shape_max_size must be >= shape_min_size");
}
static void validate_pipeline(const pipeline_def& pipe, const std::string& where) {
    const size_t bits=width_bits(pipe.width);
    if(bits<1||bits>128) throw parse_error(where+": width must be 1..128, got '"+pipe.width+"'");
    if(pipe.ops.empty()) throw parse_error(where+": pipeline is empty");
    for(const auto& m:pipe.modes)
        if(width_bits(m)<1||width_bits(m)>128)
            throw parse_error(where+": mode width '"+m+"' out of range");
    bool term=false, growth=false;
    for(size_t i=0;i<pipe.ops.size();++i){
        const node& n=pipe.ops[i];
        auto it=registry().find(n.name);
        if(it==registry().end())
            throw parse_error("line "+std::to_string(n.line)+": unknown operation '"+n.name+
                              "'. An unregistered tag is a silent no-op in both directions.");
        const op_spec& o=it->second;
        const bool last=(i+1==pipe.ops.size());
        if(!n.grain.empty()&&!o.grain)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' takes no grain list");
        if(!n.mixers.empty()&&!o.mixers)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' takes no mixer list");
        for(const auto& g:n.grain)
            if(!gray_names().count(g))
                throw parse_error("line "+std::to_string(n.line)+": unknown gray style '"+g+"'");
        if(bits<o.min_bits)
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' needs width >= "+
                              std::to_string(o.min_bits));
        if(o.even_bits&&(bits&1))
            throw parse_error("line "+std::to_string(n.line)+": '"+n.name+"' needs an even width");
        if(o.k==kind::terminal){
            if(term) throw parse_error(where+": only one terminal stage");
            if(!last) throw parse_error("line "+std::to_string(n.line)+": terminal must be last");
            if(bits>64) throw parse_error(where+": terminal stages are scalar-only");
            term=true;
        }
        if(o.k==kind::growth){
            if(!last) throw parse_error("line "+std::to_string(n.line)+": stealth_growth must be last");
            growth=true;
        }
    }
    if(term&&growth) throw parse_error(where+": stealth_growth and terminal cannot both be last");
}
static void validate(const spec& sp) {
    validate_settings(sp.settings);
    validate_pipeline(sp.pipeline, "component "+sp.name);
    for(const auto& c:sp.ciphers){
        validate_settings(c.settings);
        validate_pipeline(c.pipe, "cipher "+c.name);
    }
    const size_t pw=width_bits(sp.pipeline.width);
    for(const auto& p:sp.pools){
        if(p.members.empty())
            throw parse_error("line "+std::to_string(p.line)+": pool '"+p.name+"' has no members");
        if(p.lo<1||p.hi<p.lo) throw parse_error("pool '"+p.name+"': bad run range");
        for(const auto& m:p.members){
            const cipher_def* found=nullptr;
            for(const auto& c:sp.ciphers) if(c.name==m) found=&c;
            if(!found) throw parse_error("pool '"+p.name+"': unknown member cipher '"+m+"'");
            const size_t mw=width_bits(found->pipe.width);
            const size_t big=std::max(pw,mw), small=std::min(pw,mw);
            if(big%small!=0)
                throw parse_error("pool '"+p.name+"' member '"+m+"': width "+
                    std::to_string(mw)+" cannot re-view "+std::to_string(pw)+
                    " (reinterpret_width requires divisibility)");
            if(mw!=pw) log::warn("pool '"+p.name+"' member '"+m+"' re-views "+
                std::to_string(pw)+"-bit container as "+std::to_string(mw)+"-bit");
        }
    }
    std::set<std::string> names;
    for(const auto& p:sp.params){
        if(!names.insert(p.name).second)
            throw parse_error("duplicate param '"+p.name+"'");
    }
    const bool socket_target =
        std::find(sp.targets.begin(),sp.targets.end(),"socket")!=sp.targets.end();
    if(socket_target){
        if(sp.params.size()<2 || sp.params[1].name!="nonce" || sp.params[1].kind!="u64")
            throw parse_error("socket target requires a u64 param named 'nonce' at index 1");
    }
    for(const auto& t:sp.targets)
        if(t!="shared"&&t!="python"&&t!="tests"&&t!="console"&&t!="fileproc"&&t!="socket")
            log::warn("target '"+t+"' is not implemented — skipped");
}

// ------------------------------------------------------------------ emitters --
static std::string modes_expr(const std::vector<std::string>& ml) {
    if(ml.empty()) return "gc::DefaultBitModes";
    std::string s="gc::BitModeList<";
    for(size_t i=0;i<ml.size();++i){
        if(i) s+=", ";
        s+="gc::bitmode::size<"+std::to_string(width_bits(ml[i]))+">";
    }
    return s+">";
}
static std::string grain_alias(const node& n, const std::string& tag) {
    if(n.grain.empty()) return {};
    std::string s="using grain_"+tag+" = gc::GrainStore<";
    for(size_t i=0;i<n.grain.size();++i){
        if(i) s+=", ";
        s+="gc::GrayCodeStyle::"+gray_names().at(n.grain[i]);
    }
    return s+">;";
}
static std::string op_type(const node& n, const std::string& tag) {
    const op_spec& o=registry().at(n.name);
    std::string base="gc::"+std::string(o.cpp);
    switch(o.k){
    case kind::grain_op: case kind::bitwise_op:
        return base+"<"+(n.grain.empty()?std::string{}:"grain_"+tag)+">";
    case kind::mixer_pack: {
        std::string s=base+"<";
        for(size_t i=0;i<n.mixers.size();++i){
            if(i) s+=", ";
            auto m=mixer_names().find(n.mixers[i]);
            s += (m==mixer_names().end()) ? n.mixers[i] : "gc::"+m->second;
        }
        return s+">";
    }
    case kind::growth: {
        auto p=n.params.find("percent");
        return base+"<"+(p==n.params.end()?"25":p->second)+">";
    }
    default: return base;
    }
}
static void emit_alias(std::ostringstream& o, const std::string& alias,
                       const pipeline_def& pipe, const std::string& prefix) {
    for(size_t i=0;i<pipe.ops.size();++i){
        auto a=grain_alias(pipe.ops[i], prefix+std::to_string(i));
        if(!a.empty()) o<<a<<"\n";
    }
    o<<"using "<<alias<<" = gc::GeneticCipherT<"<<modes_expr(pipe.modes)<<", "
     <<width_expr(pipe.width)<<",\n";
    for(size_t i=0;i<pipe.ops.size();++i){
        o<<"    "<<op_type(pipe.ops[i], prefix+std::to_string(i));
        if(i+1<pipe.ops.size()) o<<",";
        o<<"\n";
    }
    o<<">;\n";
}
static void emit_settings_fn(std::ostringstream& o, const std::string& fn,
                             const std::map<std::string,std::string>& kv,
                             const std::string& parent = {}) {
    o<<"gc::EncryptionSettings "<<fn<<"() {\n";
    o<<"    gc::EncryptionSettings s"<<(parent.empty()?";":" = "+parent+"();")<<"\n";
    for(const auto& [k,v]:kv){
        const setting_spec& s=settings_table().at(k);
        const std::string val=setting_value(s,v);
        if(s.effect==seffect::inert){
            log::warn("settings: '"+k+"' is declared but never read by the header"
                      " — emitted as a comment");
            o<<"    // s."<<s.field<<" = "<<val<<";  // inert in v6.3\n";
        } else o<<"    s."<<s.field<<" = "<<val<<";\n";
    }
    o<<"    return s;\n}\n\n";
}
static void emit_op_settings(std::ostringstream& o, const pipeline_def& pipe,
                             const std::string& obj) {
    for(const auto& n:pipe.ops){
        auto r=n.params.find("rounds");
        if(r!=n.params.end() && n.name=="diffuse")
            o<<"    "<<obj<<".settings().diffusion_rounds = "<<r->second<<";\n";
        auto p=n.params.find("passes");
        if(p!=n.params.end()){
            if(n.name=="scatter") o<<"    "<<obj<<".settings().scatter_passes = "<<p->second<<";\n";
            if(n.name=="shuffle") o<<"    "<<obj<<".settings().shuffle_passes = "<<p->second<<";\n";
        }
        auto l=n.params.find("level");
        if(l!=n.params.end() && n.name.rfind("noise",0)==0)
            o<<"    "<<obj<<".settings().noise_level = "<<l->second<<";\n";
    }
}

static const char* kPoolTemplate = R"(
// Deterministic pool: the schedule depends only on (seed, rounds, lo, hi, N),
// never on the data, so decrypt regenerates it and walks it backwards.
struct gc_pool_key { const uint8_t* pw; size_t pwlen; const uint8_t* ep; size_t eplen; };

template<typename... Members>
class gc_pool_t {
    static constexpr size_t N = sizeof...(Members);
    static_assert(N > 0, "pool needs members");
    std::tuple<Members...> m_members;
    struct rec { size_t member, rounds; };

    template<size_t I>
    static void run(gc_pool_t& self, gc::container_t& d, size_t rounds, bool fwd,
                    gc_pool_key k, const std::vector<uint8_t>& canon) {
        auto& m = std::get<I>(self.m_members);
        m.set_settings(member_settings<I>());
        const auto ep2 = extend_ep(k.ep, k.eplen, canon);
        m.set_password(gc::const_byte_span(k.pw, k.pwlen));
        m.set_electronic_password(gc::const_byte_span(ep2.data(), ep2.size()));
        for (size_t r = 0; r < rounds; ++r) {
            if (fwd) m.encrypt_container(d); else m.decrypt_container(d);
        }
    }
    template<size_t... Is>
    void dispatch(std::index_sequence<Is...>, size_t idx, gc::container_t& d,
                  size_t rounds, bool fwd, gc_pool_key k,
                  const std::vector<uint8_t>& canon) {
        using Fn = void(*)(gc_pool_t&, gc::container_t&, size_t, bool, gc_pool_key,
                           const std::vector<uint8_t>&);
        static constexpr Fn table[] = { &run<Is>... };
        if (idx >= N) throw std::logic_error("pool member index out of range");
        table[idx](*this, d, rounds, fwd, k, canon);
    }
public:
    static constexpr size_t size() { return N; }
    static std::vector<rec> schedule(uint64_t seed, size_t rounds, size_t lo, size_t hi) {
        selected_prng_t rng;
        const uint8_t seed_bytes[8] = {
            static_cast<uint8_t>(seed), static_cast<uint8_t>(seed >> 8),
            static_cast<uint8_t>(seed >> 16), static_cast<uint8_t>(seed >> 24),
            static_cast<uint8_t>(seed >> 32), static_cast<uint8_t>(seed >> 40),
            static_cast<uint8_t>(seed >> 48), static_cast<uint8_t>(seed >> 56)};
        rng.seed(std::span<const uint8_t>(seed_bytes, 8), std::span<const uint8_t>());
        std::vector<rec> out;
        size_t done = 0;
        while (done < rounds) {
            const size_t m = static_cast<size_t>(rng.generate_range_u64(0, N - 1));
            const size_t rn = static_cast<size_t>(rng.generate_range_u64(lo, hi));
            const size_t chunk = std::min(rn, rounds - done);
            out.push_back({m, chunk});
            done += chunk;
        }
        return out;
    }
    void apply(gc::container_t& d, uint64_t seed, size_t rounds, size_t lo, size_t hi,
               bool fwd, gc_pool_key k, const std::vector<uint8_t>& canon) {
        const auto s = schedule(seed, rounds, lo, hi);
        auto seq = std::make_index_sequence<N>{};
        if (fwd) { for (const auto& r : s) dispatch(seq, r.member, d, r.rounds, true, k, canon); }
        else { for (size_t i = s.size(); i-- > 0;)
                   dispatch(seq, s[i].member, d, s[i].rounds, false, k, canon); }
    }
};
)";

static std::string emit_core(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — internal core. Do not edit.\n#pragma once\n";
    const std::map<std::string,std::string> prng_types = {
        {"CryptographicPRNG", ""},
        {"GeneticPrng", "genetic_prng::GeneticPrng"},
        {"LegacyGeneticPrng", "genetic_prng::LegacyGeneticPrng"},
        {"EnhancedPrng", "genetic_prng::EnhancedPrng"},
        {"ChaChaPrng", "genetic_prng::ChaChaPrng"},
        {"UltimatePrng", "genetic_prng::UltimatePrng"}
    };
    auto pit = prng_types.find(sp.prng);
    if (pit == prng_types.end()) throw std::runtime_error("unsupported PRNG: " + sp.prng);
    const std::string selected_type = sp.prng == "CryptographicPRNG"
        ? "genetic_cipher::CryptographicPRNG"
        : "genetic_cipher::SelectablePrng<" + pit->second + ">";
    o<<"#include \"genetic_prng.hpp\"\n#include \"genetic_cipher_prng_adapter.hpp\"\n";
    o<<"#define GENETIC_CIPHER_PRNG_TYPE "<<selected_type<<"\n";
    o<<"#include \"genetic_cipher.hpp\"\n#undef GENETIC_CIPHER_PRNG_TYPE\n"
       "#include <cstring>\n#include <span>\n#include <stdexcept>\n#include <string>\n#include <tuple>\n#include <vector>\n\n"
       "namespace gc = genetic_cipher;\n\n";
    o<<"using selected_prng_t = "<<selected_type<<";\n";
    for(const auto& l:sp.cpp) o<<l<<"\n";
    o<<"\nnamespace "<<sp.name<<"_core {\n\n";

    emit_settings_fn(o,"base_settings",sp.settings);
    for(const auto& c:sp.ciphers)
        emit_settings_fn(o,c.name+"_settings",c.settings,"base_settings");

    for(size_t i=0;i<sp.ciphers.size();++i)
        emit_alias(o, sp.ciphers[i].name+"_t", sp.ciphers[i].pipe,
                   "c"+std::to_string(i)+"_");
    emit_alias(o,"pipeline_t",sp.pipeline,"p");
    o<<"\n";

    if(!sp.ciphers.empty()){
        o<<"template<size_t I> gc::EncryptionSettings member_settings();\n";
        for(size_t i=0;i<sp.ciphers.size();++i)
            o<<"template<> inline gc::EncryptionSettings member_settings<"<<i<<">() { return "
             <<sp.ciphers[i].name<<"_settings(); }\n";
        o<<"\n";
    }

    o<<"inline constexpr size_t kWidthBits = "<<width_bits(sp.pipeline.width)<<";\n";
    o<<"inline constexpr size_t kParamCount = "<<sp.params.size()<<";\n";
    o<<"inline constexpr const char* kParamName[] = {";
    for(size_t i=0;i<sp.params.size();++i){ if(i) o<<", "; o<<"\""<<sp.params[i].name<<"\""; }
    if(sp.params.empty()) o<<"\"\"";
    o<<"};\n";
    o<<"inline constexpr bool kParamRequired[] = {";
    for(size_t i=0;i<sp.params.size();++i){ if(i) o<<", "; o<<(sp.params[i].required?"true":"false"); }
    if(sp.params.empty()) o<<"false";
    o<<"};\n\n";

    o<<"inline const char* params_schema() {\n    return R\"JSON([";
    for(size_t i=0;i<sp.params.size();++i){
        const auto& p=sp.params[i];
        if(i) o<<",";
        o<<"{\"i\":"<<i<<",\"name\":\""<<p.name<<"\",\"kind\":\""<<p.kind<<"\"";
        if(p.required) o<<",\"required\":true";
        else o<<",\"default\":\""<<p.def<<"\"";
        o<<"}";
    }
    o<<"]JSON\";\n}\n\n";

    o<<"inline std::vector<uint8_t> default_param(size_t i) {\n    switch (i) {\n";
    for(size_t i=0;i<sp.params.size();++i){
        const auto& p=sp.params[i];
        o<<"    case "<<i<<": { ";
        if(p.kind=="u64"||p.kind=="u32"){
            const unsigned nb = p.kind=="u64"?8:4;
            o<<"uint64_t v = uint64_t("<<(p.def.empty()?"0":p.def)<<"); std::vector<uint8_t> b("
             <<nb<<"); for (unsigned k=0;k<"<<nb<<";++k) b[k]=uint8_t(v>>(8*k)); return b; }";
        } else if(p.kind=="bool"){
            o<<"return std::vector<uint8_t>{uint8_t("
             <<((p.def=="yes"||p.def=="true"||p.def=="1")?1:0)<<")}; }";
        } else {
            o<<"const std::string s = \""<<p.def<<"\"; return std::vector<uint8_t>(s.begin(), s.end()); }";
        }
        o<<"\n";
    }
    o<<"    default: return {};\n    }\n}\n\n";

    o<<R"(inline void put32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(uint8_t(x >> (8 * i)));
}
inline uint32_t get32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

// Canonical TLV in declaration order, defaults filled in. The same logical
// inputs always produce the same blob regardless of the caller's TLV order.
inline std::vector<uint8_t> canonical_params(const uint8_t* pv, size_t plen) {
    struct slot { std::vector<uint8_t> bytes; bool seen = false; };
    std::vector<slot> slots(kParamCount ? kParamCount : 1);
    size_t pos = 0;
    while (pos < plen) {
        if (plen - pos < 8) throw std::runtime_error("params: truncated header");
        const uint32_t idx = get32(pv + pos);
        const uint32_t len = get32(pv + pos + 4);
        pos += 8;
        if (len > plen - pos) throw std::runtime_error("params: truncated value");
        if (idx >= kParamCount) throw std::runtime_error("params: unknown index");
        slots[idx].bytes.assign(pv + pos, pv + pos + len);
        slots[idx].seen = true;
        pos += len;
    }
    std::vector<uint8_t> out;
    for (size_t i = 0; i < kParamCount; ++i) {
        if (!slots[i].seen) {
            if (kParamRequired[i])
                throw std::runtime_error(std::string("params: missing required '") +
                                         kParamName[i] + "'");
            slots[i].bytes = default_param(i);
        }
        put32(out, uint32_t(i));
        put32(out, uint32_t(slots[i].bytes.size()));
        out.insert(out.end(), slots[i].bytes.begin(), slots[i].bytes.end());
    }
    return out;
}

// Key diversification, NOT an AEAD nonce: the whole keystream changes.
inline std::vector<uint8_t> extend_ep(const uint8_t* ep, size_t eplen,
                                      const std::vector<uint8_t>& canon) {
    std::vector<uint8_t> out;
    if (ep && eplen) out.assign(ep, ep + eplen);
    out.insert(out.end(), {'G','C','P','1'});
    out.insert(out.end(), canon.begin(), canon.end());
    return out;
}

inline std::vector<uint8_t> transform(const uint8_t* pw, size_t pwlen,
                                      const uint8_t* ep, size_t eplen,
                                      const uint8_t* pv, size_t plen,
                                      const uint8_t* in, size_t inlen, bool fwd) {
    if (!in || inlen == 0) throw std::runtime_error("empty input");
    const auto canon = canonical_params(pv, plen);
    const auto ep2 = extend_ep(ep, eplen, canon);
    gc::container_t c(4096, )";
    o<<width_expr(sp.pipeline.width)<<");\n";
    o<<"    c.append_bytes(in, inlen);\n"
       "    pipeline_t cipher;\n"
       "    cipher.set_settings(base_settings());\n";
    emit_op_settings(o, sp.pipeline, "cipher");
    o<<R"(    cipher.set_password(gc::const_byte_span(pw, pwlen));
    cipher.set_electronic_password(gc::const_byte_span(ep2.data(), ep2.size()));
    if (fwd) cipher.encrypt_container(c); else cipher.decrypt_container(c);
    return c.to_bytes();
}

)";
    if(!sp.pools.empty()){
        o<<kPoolTemplate<<"\n";
        for(const auto& p:sp.pools){
            o<<"using pool_"<<p.name<<"_t = gc_pool_t<";
            for(size_t i=0;i<p.members.size();++i){ if(i) o<<", "; o<<p.members[i]<<"_t"; }
            o<<">;\n";
        }
        o<<"\n";
    }
    o<<"} // namespace "<<sp.name<<"_core\n";
    return o.str();
}

static std::string emit_component(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — C ABI. Do not edit.\n";
    o<<"#include \""<<sp.name<<"_core.hpp\"\n\nnamespace core = "<<sp.name<<"_core;\n\n";
    o<<R"(#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

enum { GC_OK=0, GC_TOO_SMALL=1, GC_EMPTY=-1, GC_FAIL=-2, GC_ARG=-3 };
static thread_local std::string g_err;

GC_EXPORT const char* gc_last_error(void)        { return g_err.c_str(); }
GC_EXPORT const char* gc_params_schema(void)     { return core::params_schema(); }
GC_EXPORT uint32_t    gc_abi_version(void)       { return )" << sp.abi << R"(; }
GC_EXPORT const char* gc_component_name(void)    { return ")" << sp.name << R"("; }
GC_EXPORT const char* gc_component_version(void) { return ")" << sp.version << R"("; }
GC_EXPORT const char* gc_prng_name(void)        { return ")" << sp.prng << R"("; }
GC_EXPORT uint64_t    gc_width_bits(void)        { return core::kWidthBits; }
GC_EXPORT uint64_t    gc_stage_count(void)       { return core::pipeline_t::operation_count; }

static int finish(const std::vector<uint8_t>& b, uint8_t* out, size_t cap, size_t* n) {
    *n = b.size();
    if (!out || cap < b.size()) return GC_TOO_SMALL;
    std::memcpy(out, b.data(), b.size());
    return GC_OK;
}

static int run_ex(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                  const uint8_t* pv, size_t plen, const uint8_t* in, size_t inlen,
                  uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) return GC_EMPTY;
    try {
        return finish(core::transform(pw, pwlen, ep, eplen, pv, plen, in, inlen, fwd),
                      out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

GC_EXPORT int gc_encrypt_ex(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                            const uint8_t* pv, size_t plen, const uint8_t* in, size_t inlen,
                            uint8_t* out, size_t cap, size_t* n) {
    return run_ex(pw,pwlen,ep,eplen,pv,plen,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_decrypt_ex(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                            const uint8_t* pv, size_t plen, const uint8_t* in, size_t inlen,
                            uint8_t* out, size_t cap, size_t* n) {
    return run_ex(pw,pwlen,ep,eplen,pv,plen,in,inlen,out,cap,n,false);
}
GC_EXPORT int gc_encrypt(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                         const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return run_ex(pw,pwlen,ep,eplen,nullptr,0,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_decrypt(const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                         const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return run_ex(pw,pwlen,ep,eplen,nullptr,0,in,inlen,out,cap,n,false);
}
)";
    o<<"GC_EXPORT uint64_t gc_pool_count(void) { return "<<sp.pools.size()<<"; }\n";
    o<<"GC_EXPORT const char* gc_pool_name(uint64_t i) {\n    switch (i) {\n";
    for(size_t i=0;i<sp.pools.size();++i)
        o<<"    case "<<i<<": return \""<<sp.pools[i].name<<"\";\n";
    o<<"    default: return \"\";\n    }\n}\n";
    o<<"GC_EXPORT uint64_t gc_pool_members(uint64_t i) {\n    switch (i) {\n";
    for(size_t i=0;i<sp.pools.size();++i)
        o<<"    case "<<i<<": return core::pool_"<<sp.pools[i].name<<"_t::size();\n";
    o<<"    default: return 0;\n    }\n}\n";

    o<<R"(
static int pool_run(uint64_t which, uint64_t rounds, uint64_t seed,
                    const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                    const uint8_t* pv, size_t plen, const uint8_t* in, size_t inlen,
                    uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) return GC_EMPTY;
    if (rounds == 0) return GC_ARG;
    try {
        const auto canon = core::canonical_params(pv, plen);
        gc::container_t c(4096, )" << width_expr(sp.pipeline.width) << R"();
        c.append_bytes(in, inlen);
        core::gc_pool_key k{pw, pwlen, ep, eplen};
        switch (which) {
)";
    for(size_t i=0;i<sp.pools.size();++i){
        const auto& p=sp.pools[i];
        o<<"        case "<<i<<": { core::pool_"<<p.name<<"_t pool;\n"
           "            pool.apply(c, seed, size_t(rounds), "<<p.lo<<", "<<p.hi<<", fwd, k, canon);\n"
           "            break; }\n";
    }
    o<<R"(        default: g_err = "no such pool"; return GC_ARG;
        }
        return finish(c.to_bytes(), out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

GC_EXPORT int gc_pool_encrypt(uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                              const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,nullptr,0,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_pool_decrypt(uint64_t w, uint64_t r, uint64_t s,
                              const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                              const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,nullptr,0,in,inlen,out,cap,n,false);
}
GC_EXPORT int gc_pool_encrypt_ex(uint64_t w, uint64_t r, uint64_t s,
                                 const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                                 const uint8_t* pv, size_t plen,
                                 const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,pv,plen,in,inlen,out,cap,n,true);
}
GC_EXPORT int gc_pool_decrypt_ex(uint64_t w, uint64_t r, uint64_t s,
                                 const uint8_t* pw, size_t pwlen, const uint8_t* ep, size_t eplen,
                                 const uint8_t* pv, size_t plen,
                                 const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n) {
    return pool_run(w,r,s,pw,pwlen,ep,eplen,pv,plen,in,inlen,out,cap,n,false);
}
)";
    return o.str();
}

static std::string emit_loader(const spec& sp, const std::string& libfile,
                               const std::string& hash) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — loader for "<<sp.name<<"\n";
    o<<"#pragma once\n#include <cstdint>\n#include <cstdio>\n#include <cstring>\n"
       "#include <fstream>\n#include <stdexcept>\n#include <string>\n#include <vector>\n"
       "#if defined(_WIN32)\n# include <windows.h>\n#else\n# include <dlfcn.h>\n#endif\n\n";
    // Per-component namespace: two loaders can now coexist in one TU.
    o<<"namespace gc_loader_"<<sp.name<<" {\n"<<kSha256Source<<"\n";
    o<<R"(
inline std::string sha256_of(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    gc_sha256 h; std::vector<char> b(65536);
    while (f.read(b.data(), b.size()) || f.gcount() > 0)
        h.update(reinterpret_cast<const uint8_t*>(b.data()), size_t(f.gcount()));
    return h.hex();
}

// Tamper DETECTION, not prevention: anyone who can rewrite the library can also
// rewrite this expected hash. Treat a mismatch as "do not load".
inline constexpr const char* kExpectedSha256 = ")"<<hash<<"\";\n"
       "inline constexpr const char* kLibraryFile = \""<<libfile<<"\";\n"
       "inline constexpr uint32_t kAbiVersion = "<<sp.abi<<";\n"
       R"(
class component {
    void* h_ = nullptr;
    template<typename T> T sym(const char* n) const {
#if defined(_WIN32)
        return reinterpret_cast<T>(::GetProcAddress(reinterpret_cast<HMODULE>(h_), n));
#else
        return reinterpret_cast<T>(::dlsym(h_, n));
#endif
    }
    void close() {
        if (!h_) return;
#if defined(_WIN32)
        ::FreeLibrary(reinterpret_cast<HMODULE>(h_));
#else
        ::dlclose(h_);
#endif
        h_ = nullptr;
    }
public:
    using crypt_fn = int(*)(const uint8_t*,size_t,const uint8_t*,size_t,
                            const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    using crypt_ex_fn = int(*)(const uint8_t*,size_t,const uint8_t*,size_t,
                               const uint8_t*,size_t,
                               const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    using pool_fn = int(*)(uint64_t,uint64_t,uint64_t,
                           const uint8_t*,size_t,const uint8_t*,size_t,
                           const uint8_t*,size_t,uint8_t*,size_t,size_t*);
    crypt_fn encrypt=nullptr, decrypt=nullptr;
    crypt_ex_fn encrypt_ex=nullptr, decrypt_ex=nullptr;
    pool_fn pool_encrypt=nullptr, pool_decrypt=nullptr;
    uint64_t width_bits=0, stages=0, pools=0;
    const char* (*last_error)(void)=nullptr;
    const char* (*params_schema)(void)=nullptr;
    const char* (*pool_name)(uint64_t)=nullptr;
    uint64_t (*pool_members)(uint64_t)=nullptr;

    explicit component(const std::string& path = kLibraryFile, bool verify = true) {
        if (verify) {
            const std::string got = sha256_of(path);
            if (got.empty()) throw std::runtime_error("gc_loader: cannot read " + path);
            if (got != kExpectedSha256)
                throw std::runtime_error("gc_loader: integrity check failed for " + path);
        }
#if defined(_WIN32)
        h_ = ::LoadLibraryA(path.c_str());
#else
        h_ = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
        if (!h_) throw std::runtime_error("gc_loader: cannot load " + path);
        auto abi = sym<uint32_t(*)()>("gc_abi_version");
        if (!abi || abi() != kAbiVersion) { close(); throw std::runtime_error("gc_loader: ABI mismatch"); }
        encrypt = sym<crypt_fn>("gc_encrypt");
        decrypt = sym<crypt_fn>("gc_decrypt");
        encrypt_ex = sym<crypt_ex_fn>("gc_encrypt_ex");
        decrypt_ex = sym<crypt_ex_fn>("gc_decrypt_ex");
        pool_encrypt = sym<pool_fn>("gc_pool_encrypt");
        pool_decrypt = sym<pool_fn>("gc_pool_decrypt");
        last_error = sym<const char*(*)()>("gc_last_error");
        params_schema = sym<const char*(*)()>("gc_params_schema");
        pool_name = sym<const char*(*)(uint64_t)>("gc_pool_name");
        pool_members = sym<uint64_t(*)(uint64_t)>("gc_pool_members");
        auto w=sym<uint64_t(*)()>("gc_width_bits");
        auto s=sym<uint64_t(*)()>("gc_stage_count");
        auto p=sym<uint64_t(*)()>("gc_pool_count");
        if(w) width_bits=w();
        if(s) stages=s();
        if(p) pools=p();
        if(!encrypt||!decrypt){ close(); throw std::runtime_error("gc_loader: missing exports"); }
    }
    ~component() { close(); }
    component(const component&) = delete;
    component& operator=(const component&) = delete;

    std::string fail(const char* what) const {
        return std::string("gc_loader: ") + what + ": " + (last_error ? last_error() : "?");
    }
    std::vector<uint8_t> apply(crypt_fn fn, const std::string& pw, const std::string& ep,
                               const uint8_t* in, size_t n) const {
        size_t need=0;
        int rc = fn(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                    reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                    in, n, nullptr, 0, &need);
        if (rc != 1 && rc != 0) throw std::runtime_error(fail("sizing"));
        std::vector<uint8_t> out(need); size_t got=0;
        rc = fn(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                in, n, out.data(), out.size(), &got);
        if (rc != 0) throw std::runtime_error(fail("transform"));
        out.resize(got); return out;
    }
    std::vector<uint8_t> apply_pool(pool_fn fn, uint64_t which, uint64_t rounds, uint64_t seed,
                                    const std::string& pw, const std::string& ep,
                                    const uint8_t* in, size_t n) const {
        if (!fn) throw std::runtime_error("gc_loader: component has no pools");
        size_t need=0;
        int rc = fn(which, rounds, seed,
                    reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                    reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                    in, n, nullptr, 0, &need);
        if (rc != 1 && rc != 0) throw std::runtime_error(fail("pool sizing"));
        std::vector<uint8_t> out(need); size_t got=0;
        rc = fn(which, rounds, seed,
                reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                in, n, out.data(), out.size(), &got);
        if (rc != 0) throw std::runtime_error(fail("pool transform"));
        out.resize(got); return out;
    }
};
} // namespace )";
    o<<"gc_loader_"<<sp.name<<"\n";
    return o.str();
}

static std::string emit_python(const spec& sp, const std::string& libfile) {
    std::ostringstream o;
    o<<sp.comment<<"\n# Generated by gcgen. ctypes bindings — no build step.\n";
    o<<R"PY(import ctypes as C
import json
import os
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
_LIB = os.path.join(_HERE, ")"<<libfile<<R"(")

class ComponentError(RuntimeError):
    pass

class _Lib:
    def __init__(self, path):
        self.d = C.CDLL(path)
        self.d.gc_abi_version.restype = C.c_uint32
        for n in ("gc_component_name", "gc_component_version", "gc_prng_name",
                  "gc_last_error", "gc_params_schema"):
            getattr(self.d, n).restype = C.c_char_p
        for n in ("gc_width_bits", "gc_stage_count", "gc_pool_count"):
            getattr(self.d, n).restype = C.c_uint64
        self.d.gc_pool_name.argtypes = [C.c_uint64]
        self.d.gc_pool_name.restype = C.c_char_p
        self.d.gc_pool_members.argtypes = [C.c_uint64]
        self.d.gc_pool_members.restype = C.c_uint64
        base = [C.POINTER(C.c_uint8), C.c_size_t, C.POINTER(C.c_uint8), C.c_size_t]
        tail = [C.POINTER(C.c_uint8), C.c_size_t,
                C.POINTER(C.c_uint8), C.c_size_t, C.POINTER(C.c_size_t)]
        for n in ("gc_encrypt", "gc_decrypt"):
            f = getattr(self.d, n); f.argtypes = base + tail; f.restype = C.c_int
        for n in ("gc_encrypt_ex", "gc_decrypt_ex"):
            f = getattr(self.d, n)
            f.argtypes = base + [C.POINTER(C.c_uint8), C.c_size_t] + tail
            f.restype = C.c_int
        for n in ("gc_pool_encrypt", "gc_pool_decrypt"):
            f = getattr(self.d, n)
            f.argtypes = [C.c_uint64]*3 + base + tail
            f.restype = C.c_int
        if self.d.gc_abi_version() != )" << sp.abi << R"(:
            raise ComponentError("ABI mismatch")

_lib = _Lib(_LIB)
SCHEMA = json.loads(_lib.d.gc_params_schema().decode())

def _buf(b):
    if isinstance(b, str): b = b.encode()
    return (C.c_uint8 * len(b)).from_buffer_copy(b), len(b)

def _err(rc):
    m = _lib.d.gc_last_error()
    return ComponentError((m or b"error").decode() + " (rc=" + str(rc) + ")")

def encode_params(values):
    """values: dict name -> value. Emits the canonical TLV blob."""
    out = b""
    for p in SCHEMA:
        name, kind = p["name"], p["kind"]
        if name not in values:
            if p.get("required"): raise ComponentError("missing required param " + name)
            continue
        v = values[name]
        if kind == "u64":   raw = struct.pack("<Q", int(v))
        elif kind == "u32": raw = struct.pack("<I", int(v))
        elif kind == "bool":raw = bytes([1 if v else 0])
        else:               raw = v.encode() if isinstance(v, str) else bytes(v)
        out += struct.pack("<II", p["i"], len(raw)) + raw
    return out

def _call(fn, data, password, electronic, params, extra=(), mid=()):
    pw, pnl = _buf(password); ep, enl = _buf(electronic); src, snl = _buf(data)
    pv, pvl = _buf(params or b"")
    need = C.c_size_t(0)
    args = list(extra) + [pw, pnl, ep, enl] + list(mid) + [pv, pvl] if mid else \
           list(extra) + [pw, pnl, ep, enl]
    if mid:
        rc = fn(*args, src, snl, None, 0, C.byref(need))
    else:
        rc = fn(*args, src, snl, None, 0, C.byref(need))
    if rc not in (0, 1): raise _err(rc)
    out = (C.c_uint8 * need.value)(); got = C.c_size_t(0)
    rc = fn(*args, src, snl, out, need.value, C.byref(got))
    if rc != 0: raise _err(rc)
    return bytes(out[:got.value])

def info():
    return {"name": _lib.d.gc_component_name().decode(),
            "version": _lib.d.gc_component_version().decode(),
            "prng": _lib.d.gc_prng_name().decode(),
            "abi": int(_lib.d.gc_abi_version()),
            "width_bits": int(_lib.d.gc_width_bits()),
            "stages": int(_lib.d.gc_stage_count()),
            "pools": int(_lib.d.gc_pool_count()),
            "params": SCHEMA}

def encrypt(data, password="", electronic="", params=None):
    blob = encode_params(params or {})
    return _call(_lib.d.gc_encrypt_ex, data, password, electronic, blob, mid=(1,))

def decrypt(data, password="", electronic="", params=None):
    blob = encode_params(params or {})
    return _call(_lib.d.gc_decrypt_ex, data, password, electronic, blob, mid=(1,))

def pools():
    return [{"index": i, "name": _lib.d.gc_pool_name(i).decode(),
             "members": int(_lib.d.gc_pool_members(i))}
            for i in range(int(_lib.d.gc_pool_count()))]

class pool:
    def __init__(self, name_or_index):
        if isinstance(name_or_index, int):
            self.index = name_or_index
        else:
            m = [p["index"] for p in pools() if p["name"] == name_or_index]
            if not m: raise ComponentError("no such pool: " + str(name_or_index))
            self.index = m[0]
    def encrypt(self, data, rounds, seed, password="", electronic=""):
        return _call(_lib.d.gc_pool_encrypt, data, password, electronic, None,
                     extra=(self.index, int(rounds), int(seed)))
    def decrypt(self, data, rounds, seed, password="", electronic=""):
        return _call(_lib.d.gc_pool_decrypt, data, password, electronic, None,
                     extra=(self.index, int(rounds), int(seed)))

if __name__ == "__main__":
    print(json.dumps(info(), indent=2))
    print(json.dumps(pools(), indent=2))
)PY";
    return o.str();
}

static std::string emit_tests(const spec& sp, const std::string& libfile) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — throughput / round-trip harness.\n";
    o<<"#include <chrono>\n#include <cstdio>\n#include <fstream>\n#include <string>\n"
       "#include <vector>\n#include \""<<sp.name<<"_loader.hpp\"\n\n";
    o<<"namespace L = gc_loader_"<<sp.name<<";\n\n";
    o<<R"TEST(int main(int argc, char** argv) {
    const std::string lib = (argc > 1) ? argv[1] : L::kLibraryFile;
    const std::string log = (argc > 2) ? argv[2] : ")"<<sp.name<<R"(_stats.jsonl";
    std::ofstream out(log, std::ios::app);
    try {
        L::component c(lib);
        const std::size_t sizes[] = {1024, 4096, 16384, 65536, 1048576};
        const std::string pw = "bench-user", ep = "bench-electronic";
        int failures = 0;
        std::printf("%9s %13s %10s %10s  %s\n",
                    "bytes", "cipher_bytes", "enc_MBps", "dec_MBps", "result");
        for (std::size_t n : sizes) {
            std::vector<uint8_t> plain(n);
            for (std::size_t i = 0; i < n; ++i) plain[i] = uint8_t((i * 31u + 7u) & 0xFF);
            auto t0 = std::chrono::steady_clock::now();
            auto ct = c.apply(c.encrypt, pw, ep, plain.data(), plain.size());
            auto t1 = std::chrono::steady_clock::now();
            auto pt = c.apply(c.decrypt, pw, ep, ct.data(), ct.size());
            auto t2 = std::chrono::steady_clock::now();
            const bool ok = (pt == plain);
            if (!ok) ++failures;
            const double es = std::chrono::duration<double>(t1 - t0).count();
            const double ds = std::chrono::duration<double>(t2 - t1).count();
            const double mb = double(n) / (1024.0 * 1024.0);
            std::printf("%9zu %13zu %10.2f %10.2f  %s\n",
                        n, ct.size(), mb / es, mb / ds, ok ? "PASS" : "FAIL");
            out << "{\"component\":\")"<<sp.name<<R"(\",\"bytes\":)" << n
                << ",\"cipher_bytes\":" << ct.size()
                << ",\"enc_mbps\":" << (mb / es)
                << ",\"dec_mbps\":" << (mb / ds)
                << ",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
        }
        for (uint64_t p = 0; p < c.pools; ++p) {
            const uint64_t rounds = 12, seed = 0xA5A5A5A5A5A5A5A5ULL;
            std::vector<uint8_t> plain(16384);
            for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = uint8_t(i * 7u);
            auto t0 = std::chrono::steady_clock::now();
            auto ct = c.apply_pool(c.pool_encrypt, p, rounds, seed, pw, ep,
                                   plain.data(), plain.size());
            auto t1 = std::chrono::steady_clock::now();
            auto pt = c.apply_pool(c.pool_decrypt, p, rounds, seed, pw, ep,
                                   ct.data(), ct.size());
            auto t2 = std::chrono::steady_clock::now();
            const bool ok = (pt == plain);
            if (!ok) ++failures;
            const double mb = double(plain.size()) / (1024.0 * 1024.0);
            const char* nm = c.pool_name ? c.pool_name(p) : "?";
            std::printf("pool %-12s %8zu %10.2f %10.2f  %s\n", nm, ct.size(),
                        mb / std::chrono::duration<double>(t1 - t0).count(),
                        mb / std::chrono::duration<double>(t2 - t1).count(),
                        ok ? "PASS" : "FAIL");
            out << "{\"component\":\")"<<sp.name<<R"(\",\"pool\":\")" << nm
                << "\",\"bytes\":" << plain.size()
                << ",\"roundtrip\":" << (ok ? "true" : "false") << "}\n";
        }
        return failures ? 1 : 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "harness: %s\n", e.what());
        return 2;
    }
}
)TEST";
    return o.str();
}

static std::string emit_console(const spec& sp, const std::string& libfile) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — console interface.\n";
    o<<"#include <cstdio>\n#include <cstdlib>\n#include <fstream>\n#include <iostream>\n"
       "#include <string>\n#include <vector>\n#include \""<<sp.name<<"_loader.hpp\"\n\n";
    o<<"namespace L = gc_loader_"<<sp.name<<";\n\n";
    o<<R"(static std::string env(const char* k) { const char* v = std::getenv(k); return v ? v : ""; }
static std::vector<uint8_t> read_file(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
}
static void write_file(const std::string& p, const std::vector<uint8_t>& b) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p);
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}
static void usage() {
    std::puts(
    "commands (optional --lib PATH before the command):\n"
    "  info\n"
    "  enc <in> <out>\n"
    "  dec <in> <out>\n"
    "  pool list\n"
    "  pool enc <name> <rounds> <seed> <in> <out>\n"
    "  pool dec <name> <rounds> <seed> <in> <out>\n"
    "  bench\n"
    "credentials: GC_PASSWORD and GC_ELECTRONIC. Never argv — command lines\n"
    "are visible in ps and shell history.");
}
int main(int argc, char** argv) {
    int a = 1;
    std::string libpath = L::kLibraryFile;
    if (a < argc && std::string(argv[a]) == "--lib" && a + 1 < argc) {
        libpath = argv[a + 1]; a += 2;
    }
    if (a >= argc) { usage(); return 2; }
    try {
        L::component c(libpath);
        const std::string pw = env("GC_PASSWORD"), ep = env("GC_ELECTRONIC");
        const std::string cmd = argv[a++];
        if (cmd == "info") {
            std::printf("name=%s width=%llu stages=%llu pools=%llu\n",
                        ")"<<sp.name<<R"(", (unsigned long long)c.width_bits,
                        (unsigned long long)c.stages, (unsigned long long)c.pools);
            if (c.params_schema) std::printf("params=%s\n", c.params_schema());
            return 0;
        }
        if (cmd == "bench") {
            std::vector<uint8_t> b(65536);
            for (size_t i = 0; i < b.size(); ++i) b[i] = uint8_t(i);
            auto ct = c.apply(c.encrypt, pw, ep, b.data(), b.size());
            auto pt = c.apply(c.decrypt, pw, ep, ct.data(), ct.size());
            std::printf("64KiB -> %zu B  %s\n", ct.size(), (pt == b) ? "PASS" : "FAIL");
            return (pt == b) ? 0 : 1;
        }
        if (cmd == "enc" || cmd == "dec") {
            if (a + 2 > argc) { usage(); return 2; }
            auto in = read_file(argv[a]);
            auto out = (cmd == "enc") ? c.apply(c.encrypt, pw, ep, in.data(), in.size())
                                      : c.apply(c.decrypt, pw, ep, in.data(), in.size());
            write_file(argv[a + 1], out);
            std::printf("%zu -> %zu bytes\n", in.size(), out.size());
            return 0;
        }
        if (cmd == "pool") {
            if (a >= argc) { usage(); return 2; }
            const std::string sub = argv[a++];
            if (sub == "list") {
                for (uint64_t i = 0; i < c.pools; ++i)
                    std::printf("%llu  %-16s members=%llu\n", (unsigned long long)i,
                                c.pool_name ? c.pool_name(i) : "?",
                                (unsigned long long)(c.pool_members ? c.pool_members(i) : 0));
                return 0;
            }
            if ((sub == "enc" || sub == "dec") && a + 5 <= argc) {
                uint64_t which = c.pools;
                for (uint64_t i = 0; i < c.pools; ++i)
                    if (c.pool_name && std::string(c.pool_name(i)) == argv[a]) which = i;
                if (which == c.pools) { std::fprintf(stderr, "no such pool\n"); return 2; }
                const uint64_t rounds = std::strtoull(argv[a + 1], nullptr, 0);
                const uint64_t seed   = std::strtoull(argv[a + 2], nullptr, 0);
                auto in = read_file(argv[a + 3]);
                auto out = (sub == "enc")
                    ? c.apply_pool(c.pool_encrypt, which, rounds, seed, pw, ep, in.data(), in.size())
                    : c.apply_pool(c.pool_decrypt, which, rounds, seed, pw, ep, in.data(), in.size());
                write_file(argv[a + 4], out);
                std::printf("%zu -> %zu bytes\n", in.size(), out.size());
                return 0;
            }
            usage(); return 2;
        }
        usage(); return 2;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
)";
    (void)libfile;
    return o.str();
}

static std::string emit_fileproc(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — file/directory processor.\n";
    o<<"#include \""<<sp.name<<"_core.hpp\"\n";
    o<<"namespace core = "<<sp.name<<"_core;\n";
    o<<R"(#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>
namespace fs = std::filesystem;

// Internal glob so quoted patterns work on Windows too. * and ? stop at '/',
// ** crosses directory boundaries.
static bool glob_match(const char* p, const char* s) {
    if (!*p) return !*s;
    if (p[0] == '*' && p[1] == '*') {
        const char* q = p + 2;
        if (*q == '/') ++q;
        for (const char* t = s; ; ++t) {
            if (glob_match(q, t)) return true;
            if (!*t) break;
        }
        return false;
    }
    if (*p == '*') {
        for (const char* t = s; ; ++t) {
            if (glob_match(p + 1, t)) return true;
            if (!*t || *t == '/') break;
        }
        return false;
    }
    if (*p == '?') return *s && *s != '/' && glob_match(p + 1, s + 1);
    return *p == *s && *s && glob_match(p + 1, s + 1);
}
static std::string env(const char* k) { const char* v = std::getenv(k); return v ? v : ""; }
static std::vector<uint8_t> read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p.string());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
}
static void write_file(const fs::path& p, const std::vector<uint8_t>& b) {
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + p.string());
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}
struct job { fs::path source, relative; };
static void collect(const std::string& pattern, bool recursive, std::vector<job>& out) {
    fs::path pat(pattern);
    if (fs::is_directory(pat)) {
        if (recursive) {
            for (auto& e : fs::recursive_directory_iterator(pat))
                if (e.is_regular_file()) out.push_back({e.path(), fs::relative(e.path(), pat)});
        } else {
            for (auto& e : fs::directory_iterator(pat))
                if (e.is_regular_file()) out.push_back({e.path(), fs::relative(e.path(), pat)});
        }
        return;
    }
    if (fs::is_regular_file(pat)) { out.push_back({pat, pat.filename()}); return; }
    fs::path base = pat.parent_path();
    if (base.empty()) base = ".";
    if (!fs::exists(base)) return;
    const std::string full = (base / pat.filename()).generic_string();
    auto walk = [&](auto&& self, const fs::path& dir) -> void {
        for (auto& e : fs::directory_iterator(dir)) {
            const std::string g = e.path().generic_string();
            if (glob_match(full.c_str(), g.c_str()) && e.is_regular_file())
                out.push_back({e.path(), fs::relative(e.path(), base)});
            if (e.is_directory() &&
                (recursive || pat.filename().string().find("**") != std::string::npos))
                self(self, e.path());
        }
    };
    walk(walk, base);
}
static void usage() {
    std::puts(
    "commands:\n"
    "  enc <path|glob|dir>... --out DIR [--recursive] [--suffix .gc]\n"
    "  dec <path|glob|dir>... --out DIR [--recursive] [--suffix .gc]\n"
    "  list <path|glob|dir>... [--recursive]\n"
    "  bundle <dir> --out ARCHIVE [--recursive]\n"
    "params: --param-index N --param-value V (repeatable)\n"
    "credentials: GC_PASSWORD, GC_ELECTRONIC");
}
int main(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }
    const std::string cmd = argv[1];
    std::vector<std::string> inputs;
    std::string outdir, suffix = ".gc";
    bool recursive = false;
    std::vector<uint8_t> params;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : std::string{}; };
        if (a == "--out") outdir = next();
        else if (a == "--suffix") suffix = next();
        else if (a == "--recursive") recursive = true;
        else if (a == "--param-index") {
            const uint32_t idx = uint32_t(std::strtoul(next().c_str(), nullptr, 0));
            const std::string v = next();
            core::put32(params, idx);
            core::put32(params, uint32_t(v.size()));
            params.insert(params.end(), v.begin(), v.end());
        }
        else inputs.push_back(a);
    }
    try {
        const std::string pw = env("GC_PASSWORD"), ep = env("GC_ELECTRONIC");
        std::vector<job> jobs;
        for (const auto& in : inputs) collect(in, recursive, jobs);
        if (jobs.empty()) { std::fprintf(stderr, "no matching files\n"); return 1; }
        if (cmd == "list") {
            for (const auto& j : jobs)
                std::printf("%10llu  %s\n",
                            (unsigned long long)fs::file_size(j.source),
                            j.relative.generic_string().c_str());
            return 0;
        }
        if (cmd == "bundle") {
            // DirectoryManager keys by basename; refuse a tree with duplicates.
            std::set<std::string> seen;
            for (const auto& j : jobs)
                if (!seen.insert(j.source.filename().string()).second) {
                    std::fprintf(stderr,
                        "bundle refused: duplicate basename '%s'. The archive "
                        "directory is keyed by basename; use enc instead.\n",
                        j.source.filename().string().c_str());
                    return 1;
                }
            std::vector<uint8_t> blob;
            core::put32(blob, uint32_t(jobs.size()));
            for (const auto& j : jobs) {
                const auto b = read_file(j.source);
                const std::string n = j.source.filename().string();
                core::put32(blob, uint32_t(n.size()));
                blob.insert(blob.end(), n.begin(), n.end());
                core::put32(blob, uint32_t(b.size()));
                blob.insert(blob.end(), b.begin(), b.end());
            }
            auto ct = core::transform(
                reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                params.data(), params.size(), blob.data(), blob.size(), true);
            if (outdir.empty()) { std::fprintf(stderr, "--out required\n"); return 2; }
            write_file(outdir, ct);
            std::printf("bundled %zu files -> %zu bytes\n", jobs.size(), ct.size());
            return 0;
        }
        if (cmd != "enc" && cmd != "dec") { usage(); return 2; }
        if (outdir.empty()) { std::fprintf(stderr, "--out required\n"); return 2; }
        size_t done = 0, failed = 0;
        for (const auto& j : jobs) {
            try {
                const auto b = read_file(j.source);
                auto r = core::transform(
                    reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                    reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
                    params.data(), params.size(), b.data(), b.size(), cmd == "enc");
                fs::path dest = fs::path(outdir) / j.relative;
                if (cmd == "enc") dest += suffix;
                else if (dest.extension() == suffix) dest.replace_extension();
                write_file(dest, r);
                std::printf("%-4s %s -> %s (%zu -> %zu)\n", cmd.c_str(),
                            j.relative.generic_string().c_str(),
                            dest.generic_string().c_str(), b.size(), r.size());
                ++done;
            } catch (const std::exception& e) {
                std::fprintf(stderr, "FAIL %s: %s\n",
                             j.relative.generic_string().c_str(), e.what());
                ++failed;
            }
        }
        std::printf("\n%zu ok, %zu failed\n", done, failed);
        return failed ? 1 : 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
)";
    return o.str();
}

static std::string emit_socket(const spec& sp) {
    std::ostringstream o;
    o<<sp.comment<<"\n// Generated by gcgen — socket communications library.\n";
    o<<"#include \""<<sp.name<<"_core.hpp\"\n";
    o<<"namespace core = "<<sp.name<<"_core;\n";
    o<<R"(#include <atomic>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <vector>
#if defined(_WIN32)
# include <winsock2.h>
# include <ws2tcpip.h>
# pragma comment(lib, "ws2_32.lib")
  using sock_t = SOCKET;
  static constexpr sock_t kBad = INVALID_SOCKET;
# define GC_CLOSE closesocket
# define GC_POLL  WSAPoll
#else
# include <arpa/inet.h>
# include <netdb.h>
# include <netinet/in.h>
# include <poll.h>
# include <sys/socket.h>
# include <unistd.h>
  using sock_t = int;
  static constexpr sock_t kBad = -1;
# define GC_CLOSE ::close
# define GC_POLL  ::poll
#endif

#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

enum gc_event { GC_EV_CONNECT=1, GC_EV_ACCEPT=2, GC_EV_DATA=3,
                GC_EV_CLOSE=4, GC_EV_ERROR=5 };
typedef void (*gc_visitor)(void* user, gc_event ev, long long conn,
                           const unsigned char* data, size_t len, int code);

namespace {
void put64le(unsigned char* p, uint64_t v) { for (int i=0;i<8;++i) p[i]=uint8_t(v>>(8*i)); }
uint64_t get64le(const unsigned char* p) {
    uint64_t v=0; for (int i=7;i>=0;--i) v=(v<<8)|p[i]; return v;
}
void put32le(unsigned char* p, uint32_t v) { for (int i=0;i<4;++i) p[i]=uint8_t(v>>(8*i)); }
uint32_t get32le(const unsigned char* p) {
    return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24);
}
// Frame: "GCS1" | u64 counter LE | u32 len LE | ciphertext.
// The counter enters the cipher params, so identical plaintexts differ and a
// modified counter fails decryption. NOT a MAC: use the chacha_aead terminal and
// bind the counter into AAD if you need authentication.
constexpr size_t kHeader = 16;
constexpr uint32_t kMaxFrame = 64u * 1024u * 1024u;
struct conn_state {
    sock_t fd = kBad;
    std::deque<std::vector<unsigned char>> outbox;
    uint64_t next_counter = 1;
    uint64_t last_seen = 0;
};
} // namespace

struct gc_sock {
    std::string pw, ep;
    gc_visitor visitor = nullptr;
    void* user = nullptr;
    std::mutex m;
    std::map<long long, conn_state> conns;
    long long next_id = 1;
    sock_t listener = kBad;
    std::atomic<bool> running{false};
    std::thread worker;

    void fire(gc_event ev, long long id, const unsigned char* d, size_t n, int code) {
        gc_visitor v; void* u;
        { std::lock_guard<std::mutex> g(m); v = visitor; u = user; }
        if (v) v(u, ev, id, d, n, code);
    }
    std::vector<unsigned char> crypt(const unsigned char* p, size_t n,
                                     uint64_t counter, bool fwd) {
        std::vector<uint8_t> params;
        core::put32(params, 1);              // param index 1 = nonce
        core::put32(params, 8);
        unsigned char c[8]; put64le(c, counter);
        params.insert(params.end(), c, c + 8);
        return core::transform(
            reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
            reinterpret_cast<const uint8_t*>(ep.data()), ep.size(),
            params.data(), params.size(), p, n, fwd);
    }
    std::vector<unsigned char> frame(const unsigned char* p, size_t n, uint64_t counter) {
        auto ct = crypt(p, n, counter, true);
        if (ct.size() > kMaxFrame) throw std::runtime_error("frame too large");
        std::vector<unsigned char> f(kHeader + ct.size());
        std::memcpy(f.data(), "GCS1", 4);
        put64le(f.data() + 4, counter);
        put32le(f.data() + 12, uint32_t(ct.size()));
        std::memcpy(f.data() + kHeader, ct.data(), ct.size());
        return f;
    }
};

static bool wsa_init() {
#if defined(_WIN32)
    static std::once_flag once; static bool ok = false;
    std::call_once(once, []{ WSADATA d; ok = (WSAStartup(MAKEWORD(2,2), &d) == 0); });
    return ok;
#else
    return true;
#endif
}

GC_EXPORT gc_sock* gc_sock_create(const char* password, const char* electronic) {
    if (!wsa_init()) return nullptr;
    auto* s = new (std::nothrow) gc_sock;
    if (!s) return nullptr;
    s->pw = password ? password : "";
    s->ep = electronic ? electronic : "";
    return s;
}
GC_EXPORT void gc_sock_set_visitor(gc_sock* s, gc_visitor v, void* user) {
    if (!s) return;
    std::lock_guard<std::mutex> g(s->m);
    s->visitor = v; s->user = user;
}
GC_EXPORT void gc_sock_destroy(gc_sock* s) {
    if (!s) return;
    s->running = false;
    if (s->worker.joinable()) s->worker.join();
    for (auto& kv : s->conns) if (kv.second.fd != kBad) GC_CLOSE(kv.second.fd);
    if (s->listener != kBad) GC_CLOSE(s->listener);
    delete s;
}
GC_EXPORT const char* gc_params_schema(void) { return core::params_schema(); }

// host may be a literal IP, a DNS name, or "tcp://host:port".
GC_EXPORT long long gc_sock_connect(gc_sock* s, const char* host, unsigned short port,
                                    int timeout_ms) {
    if (!s) return -1;
    std::string t = host ? host : "";
    if (t.rfind("tcp://", 0) == 0) t = t.substr(6);
    std::string h = t, ps = std::to_string(port);
    const auto colon = t.rfind(':');
    if (colon != std::string::npos && t.find(']') < colon) {
        h = t.substr(0, colon); ps = t.substr(colon + 1);
    }
    if (h.empty()) return -1;
    addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    addrinfo* ai = nullptr;
    if (getaddrinfo(h.c_str(), ps.c_str(), &hints, &ai) != 0 || !ai) return -1;
    sock_t fd = kBad;
    for (addrinfo* a = ai; a; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == kBad) continue;
        if (::connect(fd, a->ai_addr, int(a->ai_addrlen)) == 0) break;
        GC_CLOSE(fd); fd = kBad;
    }
    freeaddrinfo(ai);
    (void)timeout_ms;   // blocking connect; use async mode for bounded waits
    if (fd == kBad) { s->fire(GC_EV_ERROR, -1, nullptr, 0, 1); return -1; }
    long long id;
    { std::lock_guard<std::mutex> g(s->m); id = s->next_id++; s->conns[id].fd = fd; }
    s->fire(GC_EV_CONNECT, id, nullptr, 0, 0);
    return id;
}

GC_EXPORT int gc_sock_listen(gc_sock* s, const char* bind_addr, unsigned short port,
                             int backlog) {
    if (!s) return -1;
    addrinfo hints{}; hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_PASSIVE;
    addrinfo* ai = nullptr;
    const char* node = (bind_addr && *bind_addr) ? bind_addr : nullptr;
    if (getaddrinfo(node, std::to_string(port).c_str(), &hints, &ai) != 0 || !ai) return -1;
    sock_t fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd == kBad) { freeaddrinfo(ai); return -1; }
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof one);
    const int rc = ::bind(fd, ai->ai_addr, int(ai->ai_addrlen));
    freeaddrinfo(ai);
    if (rc != 0 || ::listen(fd, backlog > 0 ? backlog : 16) != 0) { GC_CLOSE(fd); return -1; }
    s->listener = fd;
    return 0;
}

GC_EXPORT long long gc_sock_accept(gc_sock* s, int timeout_ms) {
    if (!s || s->listener == kBad) return -1;
    pollfd p{}; p.fd = s->listener; p.events = POLLIN;
    const int r = GC_POLL(&p, 1, timeout_ms);
    if (r <= 0) return 0;
    sockaddr_storage ss{}; socklen_t sl = sizeof ss;
    sock_t fd = ::accept(s->listener, reinterpret_cast<sockaddr*>(&ss), &sl);
    if (fd == kBad) return -1;
    long long id;
    { std::lock_guard<std::mutex> g(s->m); id = s->next_id++; s->conns[id].fd = fd; }
    s->fire(GC_EV_ACCEPT, id, nullptr, 0, 0);
    return id;
}

GC_EXPORT int gc_sock_send(gc_sock* s, long long id, const unsigned char* data, size_t len) {
    if (!s || !data || !len) return -1;
    sock_t fd; std::vector<unsigned char> f;
    try {
        std::lock_guard<std::mutex> g(s->m);
        auto it = s->conns.find(id);
        if (it == s->conns.end()) return -1;
        fd = it->second.fd;
        f = s->frame(data, len, it->second.next_counter++);
    } catch (...) { s->fire(GC_EV_ERROR, id, nullptr, 0, 2); return -1; }
    size_t off = 0;
    while (off < f.size()) {
        const auto n = ::send(fd, reinterpret_cast<const char*>(f.data() + off),
                              int(f.size() - off), 0);
        if (n <= 0) { s->fire(GC_EV_ERROR, id, nullptr, 0, 3); return -1; }
        off += size_t(n);
    }
    return 0;
}

GC_EXPORT int gc_sock_recv(gc_sock* s, long long id, unsigned char* out, size_t cap,
                           size_t* outlen, int timeout_ms) {
    if (!s || !outlen) return -1;
    *outlen = 0;
    sock_t fd;
    { std::lock_guard<std::mutex> g(s->m);
      auto it = s->conns.find(id); if (it == s->conns.end()) return -1;
      fd = it->second.fd; }
    unsigned char hdr[kHeader]; size_t got = 0;
    while (got < kHeader) {
        pollfd p{}; p.fd = fd; p.events = POLLIN;
        const int r = GC_POLL(&p, 1, timeout_ms);
        if (r == 0) return 0;
        if (r < 0) return -1;
        const auto n = ::recv(fd, reinterpret_cast<char*>(hdr + got), int(kHeader - got), 0);
        if (n <= 0) { s->fire(GC_EV_CLOSE, id, nullptr, 0, 0); return -1; }
        got += size_t(n);
    }
    if (std::memcmp(hdr, "GCS1", 4) != 0) return -1;
    const uint64_t counter = get64le(hdr + 4);
    const uint32_t plen = get32le(hdr + 12);
    if (plen > kMaxFrame) return -1;
    { std::lock_guard<std::mutex> g(s->m);
      auto& c = s->conns[id];
      if (counter <= c.last_seen) { s->fire(GC_EV_ERROR, id, nullptr, 0, 4); return -1; }
      c.last_seen = counter; }
    std::vector<unsigned char> ct(plen); got = 0;
    while (got < plen) {
        const auto n = ::recv(fd, reinterpret_cast<char*>(ct.data() + got), int(plen - got), 0);
        if (n <= 0) return -1;
        got += size_t(n);
    }
    try {
        auto pt = s->crypt(ct.data(), ct.size(), counter, false);
        if (pt.size() > cap) { *outlen = pt.size(); return 1; }
        std::memcpy(out, pt.data(), pt.size());
        *outlen = pt.size();
        s->fire(GC_EV_DATA, id, out, pt.size(), 0);
        return 0;
    } catch (...) { s->fire(GC_EV_ERROR, id, nullptr, 0, 2); return -1; }
}

GC_EXPORT int gc_sock_post(gc_sock* s, long long id, const unsigned char* data, size_t len) {
    if (!s || !data || !len) return -1;
    try {
        std::lock_guard<std::mutex> g(s->m);
        auto it = s->conns.find(id);
        if (it == s->conns.end()) return -1;
        it->second.outbox.push_back(s->frame(data, len, it->second.next_counter++));
        return 0;
    } catch (...) { s->fire(GC_EV_ERROR, id, nullptr, 0, 2); return -1; }
}

GC_EXPORT int gc_sock_start(gc_sock* s) {
    if (!s || s->running.exchange(true)) return -1;
    s->worker = std::thread([s]{
        while (s->running) {
            std::vector<pollfd> pf; std::vector<long long> ids;
            {
                std::lock_guard<std::mutex> g(s->m);
                if (s->listener != kBad) {
                    pollfd p{}; p.fd = s->listener; p.events = POLLIN;
                    pf.push_back(p); ids.push_back(0);
                }
                for (auto& kv : s->conns) {
                    pollfd p{}; p.fd = kv.second.fd; p.events = POLLIN;
                    if (!kv.second.outbox.empty()) p.events |= POLLOUT;
                    pf.push_back(p); ids.push_back(kv.first);
                }
            }
            if (pf.empty()) { std::this_thread::sleep_for(std::chrono::milliseconds(5)); continue; }
            if (GC_POLL(pf.data(), unsigned(pf.size()), 50) <= 0) continue;
            for (size_t i = 0; i < pf.size(); ++i) {
                if (!pf[i].revents) continue;
                if (ids[i] == 0) { gc_sock_accept(s, 0); continue; }
                const long long id = ids[i];
                if (pf[i].revents & POLLOUT) {
                    std::vector<unsigned char> f; sock_t fd = kBad;
                    { std::lock_guard<std::mutex> g(s->m);
                      auto it = s->conns.find(id);
                      if (it != s->conns.end() && !it->second.outbox.empty()) {
                          f = std::move(it->second.outbox.front());
                          it->second.outbox.pop_front(); fd = it->second.fd; } }
                    size_t off = 0;
                    while (!f.empty() && off < f.size()) {
                        const auto n = ::send(fd, reinterpret_cast<const char*>(f.data() + off),
                                              int(f.size() - off), 0);
                        if (n <= 0) { s->fire(GC_EV_ERROR, id, nullptr, 0, 3); break; }
                        off += size_t(n);
                    }
                }
                if (pf[i].revents & POLLIN) {
                    std::vector<unsigned char> buf(65536); size_t got = 0;
                    if (gc_sock_recv(s, id, buf.data(), buf.size(), &got, 0) < 0) {
                        std::lock_guard<std::mutex> g(s->m);
                        auto it = s->conns.find(id);
                        if (it != s->conns.end()) { GC_CLOSE(it->second.fd); s->conns.erase(it); }
                    }
                }
            }
        }
    });
    return 0;
}
GC_EXPORT int gc_sock_stop(gc_sock* s) {
    if (!s) return -1;
    s->running = false;
    if (s->worker.joinable()) s->worker.join();
    return 0;
}
)";
    return o.str();
}

// -------------------------------------------------------------- build driver --
static std::string quote(const std::string& s){ return "\""+s+"\""; }
static int run_tool(const std::string& cmd) {
    log::tool("$ " + cmd);
#if defined(_WIN32)
    FILE* p = _popen((cmd + " 2>&1").c_str(), "r");
#else
    FILE* p = ::popen((cmd + " 2>&1").c_str(), "r");
#endif
    if (!p) { log::error("cannot spawn tool"); return -1; }
    char line[4096];
    while (std::fgets(line, sizeof line, p)) {
        std::string s(line);
        while (!s.empty() && (s.back()=='\n'||s.back()=='\r')) s.pop_back();
        if (!s.empty()) log::tool(s);
    }
#if defined(_WIN32)
    return _pclose(p);
#else
    int st = ::pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
#endif
}
static std::string bget(const spec& sp, const std::string& k, const std::string& d={}) {
    auto i=sp.build.find(k);
    return (i==sp.build.end()||i->second.empty()) ? d : i->second[0];
}
static void write_file(const fs::path& p, const std::string& t) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write "+p.string());
    f<<t; log::info("wrote "+p.string());
}
static bool want(const spec& sp, const std::string& t) {
    return std::find(sp.targets.begin(), sp.targets.end(), t) != sp.targets.end();
}

static int build_all(const spec& sp, const fs::path& root, bool emit_only,
                     bool run_tests_flag, const std::string& plat) {
    const std::string cxx=bget(sp,"cxx","g++"), std_=bget(sp,"std","c++20"),
                      opt=bget(sp,"opt","2");
    std::string flags=" -std="+std_+" -O"+opt+" -fPIC";
    static const std::vector<std::string> empty_build_values;
    auto build_values = [&](const std::string& key) -> const std::vector<std::string>& {
        auto it = sp.build.find(key);
        return it == sp.build.end() ? empty_build_values : it->second;
    };
    for(const auto& d:build_values("include")) flags+=" -I"+quote(d);
    for(const auto& d:build_values("define"))  flags+=" -D"+d;
    std::string libs;
    for(const auto& d:build_values("libpath")) libs+=" -L"+quote(d);
    for(const auto& d:build_values("link"))    libs+=" -l"+d;
    if(bget(sp,"static-runtime")=="yes") libs+=" -static-libgcc -static-libstdc++";
#if !defined(_WIN32)
    const std::string thread_lib = " -pthread";
#else
    const std::string thread_lib = "";
#endif

    bool header_ok=false;
    for(const auto& d:build_values("include")){
        std::ifstream h(fs::path(d)/"genetic_cipher.hpp");
        if(!h) continue;
        std::string all((std::istreambuf_iterator<char>(h)), std::istreambuf_iterator<char>());
        std::ifstream prng_h(fs::path(d)/"genetic_prng.hpp");
        std::ifstream adapter_h(fs::path(d)/"genetic_cipher_prng_adapter.hpp");
        std::ifstream interface_h(fs::path(d)/"genetic_cipher_prng_interface.hpp");
        if(all.find("is_pqc_terminal")!=std::string::npos && prng_h && adapter_h && interface_h) header_ok=true;
        else log::error("genetic_cipher.hpp in "+d+" lacks the terminal-trait patch");
    }
    if(!header_ok){ log::error("no patched genetic_cipher.hpp plus genetic_prng.hpp, adapter, and interface headers on the include path"); return 3; }

    fs::path dir = root/sp.name/plat;
    fs::create_directories(dir);

#if defined(_WIN32)
    const std::string libfile = sp.name+".dll";         const std::string shared=" -shared";
    const std::string sockfile = sp.name+"_socket.dll";
#elif defined(__APPLE__)
    const std::string libfile = "lib"+sp.name+".dylib"; const std::string shared=" -dynamiclib";
    const std::string sockfile = "lib"+sp.name+"_socket.dylib";
#else
    const std::string libfile = "lib"+sp.name+".so";    const std::string shared=" -shared";
    const std::string sockfile = "lib"+sp.name+"_socket.so";
#endif

    write_file(dir/(sp.name+"_core.hpp"),      emit_core(sp));
    write_file(dir/(sp.name+"_component.cpp"), emit_component(sp));
    write_file(dir/(sp.name+"_loader.hpp"),    emit_loader(sp, libfile, std::string(64,'0')));
    if(want(sp,"python"))   write_file(dir/(sp.name+".py"),           emit_python(sp, libfile));
    if(want(sp,"tests"))    write_file(dir/(sp.name+"_tests.cpp"),    emit_tests(sp, libfile));
    if(want(sp,"console"))  write_file(dir/(sp.name+"_console.cpp"),  emit_console(sp, libfile));
    if(want(sp,"fileproc")) write_file(dir/(sp.name+"_files.cpp"),    emit_fileproc(sp));
    if(want(sp,"socket"))   write_file(dir/(sp.name+"_socket.cpp"),   emit_socket(sp));
    if(emit_only){ log::info("emit-only: stopping before compilation"); return 0; }

    const fs::path libpath = dir/libfile;
    if(run_tool(cxx+flags+shared+" "+quote((dir/(sp.name+"_component.cpp")).string())+
                " -o "+quote(libpath.string())+libs+thread_lib)!=0){
        log::error("component build failed"); return 4;
    }
    log::info("built "+libpath.string());
    const std::string hash = sha256_file(libpath);
    log::info("sha256 "+hash);
    // Re-emit with the real fingerprint of the binary just produced.
    write_file(dir/(sp.name+"_loader.hpp"), emit_loader(sp, libfile, hash));

    auto exe_flags = flags + " -I" + quote(dir.string());
    if(want(sp,"tests")){
        const fs::path exe = dir/(sp.name+"_tests");
        std::string cmd = cxx+exe_flags+" "+quote((dir/(sp.name+"_tests.cpp")).string())+
                          " -o "+quote(exe.string());
#if !defined(_WIN32)
        cmd += " -ldl";
#endif
        if(run_tool(cmd)!=0){ log::error("harness build failed"); return 5; }
        if(run_tests_flag){
            log::info("running harness");
            if(run_tool(quote(exe.string())+" "+quote(libpath.string())+" "+
                        quote((dir/(sp.name+"_stats.jsonl")).string()))!=0)
                log::warn("harness reported failures");
        }
    }
    if(want(sp,"console")){
        const fs::path exe = dir/(sp.name+"_console");
        std::string cmd = cxx+exe_flags+" "+quote((dir/(sp.name+"_console.cpp")).string())+
                          " -o "+quote(exe.string());
#if !defined(_WIN32)
        cmd += " -ldl";
#endif
        if(run_tool(cmd)!=0){ log::error("console build failed"); return 5; }
    }
    if(want(sp,"fileproc")){
        const fs::path exe = dir/(sp.name+"_files");
        if(run_tool(cxx+exe_flags+" "+quote((dir/(sp.name+"_files.cpp")).string())+
                    " -o "+quote(exe.string())+libs+thread_lib)!=0){
            log::error("file processor build failed"); return 5;
        }
    }
    if(want(sp,"socket")){
        const fs::path so = dir/sockfile;
        std::string cmd = cxx+exe_flags+shared+" "+
                          quote((dir/(sp.name+"_socket.cpp")).string())+
                          " -o "+quote(so.string())+libs+thread_lib;
#if defined(_WIN32)
        cmd += " -lws2_32";
#endif
        if(run_tool(cmd)!=0){ log::error("socket library build failed"); return 5; }
        log::info("built "+so.string());
    }
    return 0;
}

// ---------------------------------------------------------------------- CLI --
static void usage() {
    std::cout <<
    "gcgen — genetic_cipher component generator\n"
    "  --input FILE      .gc definition\n"
    "  --pipeline TEXT   inline definition\n"
    "  --out DIR         output root (default ./build)\n"
    "  --log FILE        append log\n"
    "  --platform NAME   output subdirectory label\n"
    "  --prng NAME       cipher + pool PRNG (default CryptographicPRNG): CryptographicPRNG, GeneticPrng, LegacyGeneticPrng, EnhancedPrng, ChaChaPrng, UltimatePrng\n"
    "  --target NAME     override targets (repeatable)\n"
    "  --emit-only       generate sources only\n"
    "  --run-tests       build and run the harness\n"
    "  --verbose         echo compiler output\n";
}
int main(int argc, char** argv) {
    std::string input, inline_text, logfile, plat, prng_override;
    fs::path root="build";
    bool emit_only=false, run_tests_flag=false;
    std::vector<std::string> targets;
    for(int i=1;i<argc;++i){
        std::string a=argv[i];
        auto next=[&]()->std::string{ return (i+1<argc)?argv[++i]:std::string{}; };
        if(a=="--input") input=next();
        else if(a=="--pipeline") inline_text=next();
        else if(a=="--out") root=next();
        else if(a=="--log") logfile=next();
        else if(a=="--platform") plat=next();
        else if(a=="--prng") prng_override=next();
        else if(a=="--target") targets.push_back(next());
        else if(a=="--emit-only") emit_only=true;
        else if(a=="--run-tests") run_tests_flag=true;
        else if(a=="--verbose") log::verbose=true;
        else if(a=="--help"||a=="-h"){ usage(); return 0; }
        else { std::cerr<<"unknown option: "<<a<<"\n"; usage(); return 2; }
    }
    if(!logfile.empty()) log::sink.open(logfile, std::ios::app);
    if(plat.empty()){
#if defined(_WIN32)
        plat="windows";
#elif defined(__APPLE__)
        plat="macos";
#else
        plat="linux";
#endif
    }
    try {
        std::string text;
        if(!inline_text.empty()) text=inline_text;
        else if(!input.empty()){
            std::ifstream f(input);
            if(!f) throw std::runtime_error("cannot open "+input);
            text.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        } else { usage(); return 2; }
        spec sp=parse(text);
        if(!prng_override.empty()) sp.prng=prng_override;
        static const std::vector<std::string> supported_prngs = {
            "CryptographicPRNG", "GeneticPrng", "LegacyGeneticPrng", "EnhancedPrng", "ChaChaPrng", "UltimatePrng"};
        if(std::find(supported_prngs.begin(), supported_prngs.end(), sp.prng) == supported_prngs.end())
            throw std::runtime_error("unknown --prng '" + sp.prng + "' (see --help)");
        if(!targets.empty()) sp.targets=targets;
        validate(sp);
        log::info("component '"+sp.name+"' v"+sp.version+", width "+
                  std::to_string(width_bits(sp.pipeline.width))+" bits, "+
                  std::to_string(sp.pipeline.ops.size())+" stages, "+
                  std::to_string(sp.ciphers.size())+" ciphers, "+
                  std::to_string(sp.pools.size())+" pools, "+
                  std::to_string(sp.params.size())+" params, PRNG "+sp.prng+
                  (sp.prng == "CryptographicPRNG" ? " (existing default)" : " (experimental; not a CSPRNG)"));
        return build_all(sp, root, emit_only, run_tests_flag, plat);
    } catch(const std::exception& e){ log::error(e.what()); return 1; }
}
