#!/usr/bin/env python3
"""gcgen v4 - genetic_cipher component factory (YAML-driven Python orchestrator).

cipher.yaml -> arranged C++ headers + core/ABI/ext/chain sources + C++ extensions
wired through an abstract interface -> compiled components (.so/.dll/.dylib/.a/.lib)
per platform+arch, public C header, ctypes bindings, loader (optionally sealed and
hash-pinned), front-ends, applications, CMake/pkg-config build descriptions.

Compiler options, paths, toolchain selection and architectures live in the YAML
(toolchain:), not on the command line. --lint runs every toolchain syntax check
without producing binaries and writes the full transcript to the log.

Exit codes: 0 ok, 1 definition error, 2 usage, 3 header set unusable,
            4 component build failed, 5 auxiliary build failed, 6 tests failed,
            7 lint found errors.
"""
import argparse, hashlib, importlib.util, json, math, os, platform, re, shlex, shutil, struct, subprocess, sys, tarfile, tempfile, urllib.error, urllib.request
from dataclasses import dataclass, field
from pathlib import Path

TOOL_VERSION = "4.1.0"
ABI_VERSION = 2


# ------------------------------------------------------ OpenSSL bootstrap --
# OpenSSL is an external dependency; gcgen downloads only official immutable
# release archives and verifies the publisher-provided SHA-256 sidecar before
# extraction or execution. The default is the maintained 3.5 LTS line.
OPENSSL_DEFAULT_VERSION = "3.5.10"
OPENSSL_RELEASE_URL = "https://github.com/openssl/openssl/releases/download/openssl-{version}/openssl-{version}.tar.gz"

class OpenSSLBuildError(Exception):
    pass

def _openssl_download(url, destination):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(destination.name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": f"gcgen/{TOOL_VERSION}"})
    try:
        with urllib.request.urlopen(request, timeout=90) as response, tmp.open("wb") as out:
            while True:
                block = response.read(1024 * 1024)
                if not block:
                    break
                out.write(block)
        tmp.replace(destination)
    except (OSError, urllib.error.URLError) as exc:
        tmp.unlink(missing_ok=True)
        raise OpenSSLBuildError(f"download failed for {url}: {exc}") from exc
    return destination

def _openssl_sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def _openssl_expected_sha256(version, cache_dir, explicit=None):
    if explicit:
        value = str(explicit).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise OpenSSLBuildError("--openssl-sha256 must be exactly 64 hexadecimal characters")
        return value
    sidecar = Path(cache_dir) / f"openssl-{version}.tar.gz.sha256"
    if not sidecar.is_file():
        url = OPENSSL_RELEASE_URL.format(version=version) + ".sha256"
        _openssl_download(url, sidecar)
    contents = sidecar.read_text(encoding="ascii", errors="replace")
    match = re.search(r"(?i)\b([0-9a-f]{64})\b", contents)
    if not match:
        raise OpenSSLBuildError(f"official SHA-256 sidecar has no digest: {sidecar}")
    return match.group(1).lower()

def _openssl_safe_extract(archive, destination):
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            name = Path(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise OpenSSLBuildError(f"unsafe path in OpenSSL source archive: {member.name}")
            # Reject links and special files; the official release archive does
            # not need them, and rejecting them avoids extraction redirection.
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise OpenSSLBuildError(f"unsupported link/special entry in OpenSSL archive: {member.name}")
            target = (destination / name).resolve()
            if target != destination and destination not in target.parents:
                raise OpenSSLBuildError(f"archive entry escapes extraction directory: {member.name}")
        tf.extractall(destination, members=members)
    expected = destination / Path(archive).name.removesuffix(".tar.gz")
    if expected.is_dir():
        return expected
    candidates = [x for x in destination.iterdir() if x.is_dir()]
    if len(candidates) != 1:
        raise OpenSSLBuildError("cannot determine extracted OpenSSL source directory")
    return candidates[0]

def _openssl_configure_target():
    machine = platform.machine().lower()
    if sys.platform.startswith("linux"):
        if machine in ("x86_64", "amd64"):
            return "linux-x86_64"
        if machine in ("aarch64", "arm64"):
            return "linux-aarch64"
        if machine in ("i386", "i686", "x86"):
            return "linux-x86"
        raise OpenSSLBuildError(f"unsupported Linux host architecture for automatic OpenSSL build: {machine}")
    if sys.platform == "darwin":
        if machine in ("arm64", "aarch64"):
            return "darwin64-arm64-cc"
        if machine in ("x86_64", "amd64"):
            return "darwin64-x86_64-cc"
        raise OpenSSLBuildError(f"unsupported macOS host architecture for automatic OpenSSL build: {machine}")
    if sys.platform == "win32":
        return "VC-WIN64A" if sys.maxsize > 2**32 else "VC-WIN32"
    raise OpenSSLBuildError(
        f"automatic OpenSSL source builds are not configured for {sys.platform}; "
        "build OpenSSL for the target platform separately and pass --openssl-prefix"
    )

def build_openssl(version=OPENSSL_DEFAULT_VERSION, prefix=".gcgen/deps/openssl",
                  cache_dir=".gcgen/cache/openssl", jobs=None, explicit_sha256=None,
                  static_only=False, force=False):
    if not re.fullmatch(r"3\.5\.\d+", str(version)):
        raise OpenSSLBuildError("gcgen currently pins OpenSSL to the supported 3.5 LTS series (version must be 3.5.x)")
    prefix = Path(prefix).expanduser().resolve()
    cache_dir = Path(cache_dir).expanduser().resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)
    marker = prefix / "gcgen-openssl.json"
    if marker.is_file() and not force:
        try:
            state = json.loads(marker.read_text(encoding="utf-8"))
            if state.get("version") == version and state.get("static_only") == bool(static_only):
                if (prefix / "include/openssl/opensslv.h").is_file():
                    info(f"using existing OpenSSL {version} installation at {prefix}")
                    return prefix
        except (OSError, ValueError):
            pass
    archive = cache_dir / f"openssl-{version}.tar.gz"
    expected = _openssl_expected_sha256(version, cache_dir, explicit_sha256)
    if archive.is_file() and _openssl_sha256_file(archive) != expected:
        warn("cached OpenSSL archive checksum mismatch; removing cached archive")
        archive.unlink()
    if not archive.is_file():
        _openssl_download(OPENSSL_RELEASE_URL.format(version=version), archive)
    actual = _openssl_sha256_file(archive)
    if actual != expected:
        archive.unlink(missing_ok=True)
        raise OpenSSLBuildError(f"OpenSSL SHA-256 mismatch: expected {expected}, got {actual}")
    info(f"verified OpenSSL {version} source archive (SHA-256 {actual})")

    source = _openssl_safe_extract(archive, cache_dir / "src")
    target = _openssl_configure_target()
    prefix.parent.mkdir(parents=True, exist_ok=True)
    perl = shutil.which("perl")
    if not perl:
        raise OpenSSLBuildError("OpenSSL source build requires Perl on PATH")
    configure = [perl, "Configure", target, f"--prefix={prefix}",
                 f"--openssldir={prefix / 'ssl'}", "--libdir=lib", "no-tests"]
    if static_only:
        configure.append("no-shared")
    info("configuring OpenSSL for " + target)
    subprocess.run(configure, cwd=source, check=True)
    if sys.platform == "win32":
        make = shutil.which("nmake")
        if not make:
            raise OpenSSLBuildError("Windows OpenSSL source builds require Visual Studio Build Tools (nmake)")
        subprocess.run([make], cwd=source, check=True)
        subprocess.run([make, "install_sw"], cwd=source, check=True)
    else:
        make = shutil.which("gmake") or shutil.which("make")
        if not make:
            raise OpenSSLBuildError("OpenSSL source build requires make or gmake")
        count = max(1, int(jobs or (os.cpu_count() or 2)))
        subprocess.run([make, "-j", str(count)], cwd=source, check=True)
        subprocess.run([make, "install_sw"], cwd=source, check=True)
    marker.write_text(json.dumps({
        "version": version, "sha256": actual, "configure_target": target,
        "static_only": bool(static_only), "prefix": str(prefix)
    }, indent=2) + "\n", encoding="utf-8")
    info(f"installed OpenSSL {version} to {prefix}")
    return prefix

def configure_openssl_prefix(prefix, sp=None):
    prefix = Path(prefix).expanduser().resolve()
    include = prefix / "include"
    version_header = include / "openssl/opensslv.h"
    if not version_header.is_file():
        raise OpenSSLBuildError(f"OpenSSL headers not found at {version_header}")
    header_text = version_header.read_text(encoding="ascii", errors="replace")
    major = re.search(r"^#\s*define\s+OPENSSL_VERSION_MAJOR\s+(\d+)", header_text, re.M)
    minor = re.search(r"^#\s*define\s+OPENSSL_VERSION_MINOR\s+(\d+)", header_text, re.M)
    if major and minor and (int(major.group(1)), int(minor.group(1))) < (3, 5):
        raise OpenSSLBuildError("genetic_cipher requires OpenSSL 3.5 or newer; supplied prefix is older")
    lib_candidates = [prefix / "lib", prefix / "lib64"]
    lib = next((x for x in lib_candidates if x.is_dir()), prefix / "lib")
    os.environ["OPENSSL_ROOT_DIR"] = str(prefix)
    os.environ["OPENSSL_INCLUDE_DIR"] = str(include)
    os.environ["CMAKE_PREFIX_PATH"] = str(prefix) + (os.pathsep + os.environ["CMAKE_PREFIX_PATH"] if os.environ.get("CMAKE_PREFIX_PATH") else "")
    for env_name, value in (("CPATH", include), ("CPLUS_INCLUDE_PATH", include),
                            ("C_INCLUDE_PATH", include), ("LIBRARY_PATH", lib)):
        os.environ[env_name] = str(value) + (os.pathsep + os.environ[env_name] if os.environ.get(env_name) else "")
    if sys.platform == "darwin":
        key = "DYLD_LIBRARY_PATH"
        runtime_dirs = [lib]
    elif os.name == "nt":
        key = "PATH"
        runtime_dirs = [prefix / "bin", lib]
        os.environ["INCLUDE"] = str(include) + (os.pathsep + os.environ["INCLUDE"] if os.environ.get("INCLUDE") else "")
        os.environ["LIB"] = str(lib) + (os.pathsep + os.environ["LIB"] if os.environ.get("LIB") else "")
    else:
        key = "LD_LIBRARY_PATH"
        runtime_dirs = [lib]
    for runtime_dir in reversed(runtime_dirs):
        os.environ[key] = str(runtime_dir) + (os.pathsep + os.environ[key] if os.environ.get(key) else "")
    if sp is not None:
        for key, value in (("include", str(include)), ("libpath", str(lib))):
            if value not in sp.build.setdefault(key, []):
                sp.build[key].append(value)
        # OpenSSL SSL and Crypto are explicitly linked for the downloaded build.
        for name in ("ssl", "crypto"):
            if name not in sp.build.setdefault("link", []):
                sp.build["link"].append(name)
        sp.toolchain["openssl_root"] = str(prefix)
        sp.toolchain["openssl_static"] = bool((prefix / "gcgen-openssl.json").is_file() and
            json.loads((prefix / "gcgen-openssl.json").read_text(encoding="utf-8")).get("static_only"))
    info(f"OpenSSL include and library paths configured from {prefix}")
    return prefix

# ---------------------------------------------------------------- YAML input --
# PyYAML is used when present; otherwise a built-in subset loader handles the
# schema (nested maps/lists, flow [..]/{..}, block scalars |/>, quotes, comments).
def _flow_split(s):
    out, depth, cur, q = [], 0, "", None
    for ch in s:
        if q:
            cur += ch
            if ch == q: q = None
            continue
        if ch in "'\"": q = ch; cur += ch; continue
        if ch in "[{": depth += 1
        if ch in "]}": depth -= 1
        if ch == "," and depth == 0: out.append(cur.strip()); cur = ""; continue
        cur += ch
    if cur.strip(): out.append(cur.strip())
    return out

def _scalar(tok):
    t = tok.strip()
    if t == "" or t in ("null","~"): return None
    if t in ("true","True","yes","on"): return True
    if t in ("false","False","no","off"): return False
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"": return t[1:-1]
    if t.startswith("[") and t.endswith("]"):
        return [_scalar(x) for x in _flow_split(t[1:-1])]
    if t.startswith("{") and t.endswith("}"):
        d = {}
        for item in _flow_split(t[1:-1]):
            k, _, v = item.partition(":")
            d[_scalar(k)] = _scalar(v)
        return d
    try: return int(t, 0)
    except ValueError: pass
    try: return float(t)
    except ValueError: pass
    return t

def _subset_yaml(text):
    lines = []
    for raw in text.splitlines():
        if "\t" in raw: raise GcError("yaml: tabs are not allowed")
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"): continue
        indent = len(raw) - len(stripped)
        lines.append((indent, stripped))
    pos = 0
    def strip_comment(s):
        q = None; out = ""
        for ch in s:
            if q:
                out += ch
                if ch == q: q = None
                continue
            if ch in "'\"": q = ch; out += ch; continue
            if ch == "#": break
            out += ch
        return out.rstrip()
    def block(indent):
        nonlocal pos
        if pos >= len(lines): return None
        ind, body = lines[pos]
        if ind < indent: return None
        if body.startswith("- "):
            seq = []
            while pos < len(lines) and lines[pos][0] == ind and lines[pos][1].startswith("- "):
                item = strip_comment(lines[pos][1][2:])
                pos += 1
                if ":" in item and not item.startswith(("[","{","'","\"")):
                    k, _, v = item.partition(":")
                    d = {k.strip(): _scalar(strip_comment(v)) if v.strip() else block(ind + 2)}
                    sub = block(ind + 2)
                    if isinstance(sub, dict): d.update(sub)
                    seq.append(d)
                else:
                    seq.append(_scalar(item))
            return seq
        mapping = {}
        while pos < len(lines) and lines[pos][0] == ind:
            body = lines[pos][1]
            if body.startswith("- "): break
            key, _, rest = strip_comment(body).partition(":")
            key = key.strip(); rest = rest.strip()
            pos += 1
            if rest in ("|","|-",">",">-"):
                buf = []
                while pos < len(lines) and lines[pos][0] > ind:
                    buf.append(" " * (lines[pos][0] - ind - 2) + lines[pos][1]); pos += 1
                joiner = "\n" if rest.startswith("|") else " "
                val = joiner.join(buf)
                if not rest.endswith("-"): val += "\n"
                mapping[key] = val
            elif rest == "":
                mapping[key] = block(ind + 1) if pos < len(lines) and lines[pos][0] > ind else None
            else:
                mapping[key] = _scalar(rest)
        return mapping
    doc = block(0)
    return doc if doc is not None else {}

def yaml_load(text):
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text) or {}
    except ImportError:
        return _subset_yaml(text)

# --------------------------------------------------------------- registries --
# kind: grain | bitwise | pack | mode | plain | shape | terminal | growth
# (cpp tag, accepts grain list, accepts mixer list, min width bits, even width)
_OPS = {
 "scatter":("grain","Scatter",1,0,1,0), "shuffle":("grain","Shuffle",1,0,1,0),
 "diffuse":("grain","Diffuse",1,0,1,0), "mix":("grain","Mix",1,0,1,0),
 "mix_rotate_xor":("grain","MixRotateXor",1,0,2,0),
 "hash_chain_mixer":("grain","HashChainMixer",1,0,1,0),
 "permute":("grain","Permute",1,0,1,0), "rotate":("grain","Rotate",1,0,1,0),
 "flip":("grain","Flip",1,0,1,0), "swap":("grain","Swap",1,0,1,0),
 "buffer_bitwise":("grain","BufferBitwiseTransform",1,0,1,0),
 "buffer_bitwise128":("grain","BufferBitwiseTransform128",1,0,128,0),
 "radix_dictionary":("grain","RadixDictionaryTransform",1,0,1,0),
 "arith_negate":("grain","ArithmeticNegate",1,0,1,0), "arith_add":("grain","ArithmeticAdd",1,0,1,0),
 "arith_sub":("grain","ArithmeticSub",1,0,1,0), "arith_mul":("grain","ArithmeticMul",1,0,1,0),
 "arith_div":("grain","ArithmeticDiv",1,0,1,0),
 "byte_swap":("grain","ByteSwap",1,0,16,0), "byte_reverse":("grain","ByteReverse",1,0,8,0),
 "byte_rotate":("grain","ByteRotate",1,0,16,0),
 "word_swap":("grain","WordSwap",1,0,32,1), "word_mix":("grain","WordMix",1,0,32,1),
 "xorshift":("grain","TransformXorShift",1,0,1,0), "chacha_legacy":("grain","TransformChaCha",1,0,1,0),
 "sbox":("grain","TransformSbox",1,0,1,0),
 "chunk_permute":("grain","ChunkPermute",1,0,1,0), "chunk_cascade":("grain","ChunkCascade",1,0,1,0),
 "cascade":("grain","Cascade",1,0,1,0), "spiral":("grain","Spiral",1,0,1,0),
 "interleave":("grain","Interleave",1,0,1,0), "entangle":("grain","Entangle",1,0,1,0),
 "fractal_permute":("grain","FractalPermute",1,0,1,0),
 "not":("bitwise","BitwiseNot",0,0,1,0), "rotl":("bitwise","BitwiseRotL",0,0,1,0),
 "rotr":("bitwise","BitwiseRotR",0,0,1,0), "reverse":("bitwise","BitwiseReverse",0,0,1,0),
 "swap_nibbles":("bitwise","BitwiseSwapNibbles",0,0,1,0), "gray":("bitwise","BitwiseGrayCode",0,0,1,0),
 "xor":("bitwise","BitwiseXor",0,0,1,0), "and":("bitwise","BitwiseAnd",0,0,1,0), "or":("bitwise","BitwiseOr",0,0,1,0),
 "avalanche":("pack","Avalanche",0,1,1,0), "chaos_inject":("pack","ChaosInject",0,1,1,0),
 "buffer_mixer":("pack","BufferMixer",0,1,1,0), "dual_block_weave":("pack","DualBlockWeave",0,1,1,0),
 "instruction_cascade":("pack","InstructionCascade",0,1,1,0),
 "state_machine_mix":("pack","StateMachineMix",0,1,1,0),
 "loop_fusion":("pack","LoopFusion",0,1,1,0), "block_resonance":("pack","BlockResonance",0,1,1,0),
 "push_mode":("mode","PushMode",0,0,1,0), "pop_mode":("mode","PopMode",0,0,1,0),
 "switch_mode":("mode","SwitchMode",0,0,1,0), "mode_cycle":("mode","ModeCycle",0,0,1,0),
 "mode_feedback":("mode","ModeFeedback",0,0,1,0),
 "parallel_scatter":("plain","ParallelScatter",0,0,1,0),
 "parallel_shuffle":("plain","ParallelShuffle",0,0,1,0),
 "parallel_diffuse":("plain","ParallelDiffuse",0,0,1,0),
 "noise_white":("plain","NoiseWhite",0,0,1,0), "noise_pink":("plain","NoisePink",0,0,1,0),
 "noise_brown":("plain","NoiseBrown",0,0,1,0), "noise_gaussian":("plain","NoiseGaussian",0,0,1,0),
 "noise_impulse":("plain","NoiseImpulse",0,0,1,0), "noise_quantum":("plain","NoiseQuantum",0,0,1,0),
 "noise_adaptive":("plain","NoiseAdaptive",0,0,1,0), "noise_structured":("plain","NoiseStructured",0,0,1,0),
 "noise_chaotic":("plain","NoiseChaotic",0,0,1,0),
 "spiral_transform":("plain","SpiralTransform",0,0,1,0), "voronoi_transform":("plain","VoronoiTransform",0,0,1,0),
 "fractal_transform":("plain","FractalTransform",0,0,1,0), "mobius_transform":("plain","MobiusTransform",0,0,1,0),
 "hyperbolic_transform":("plain","HyperbolicTransform",0,0,1,0),
 "nested_subdivide":("plain","NestedSubdivide",0,0,1,0), "strip_band_weave":("plain","StripBandWeave",0,0,1,0),
 "square":("shape","SquareTransform",0,0,1,0), "circle":("shape","CircleTransform",0,0,1,0),
 "triangle":("shape","TriangleTransform",0,0,1,0), "pentagon":("shape","PentagonTransform",0,0,1,0),
 "hexagon":("shape","HexagonTransform",0,0,1,0), "octagon":("shape","OctagonTransform",0,0,1,0),
 "modexp":("shape","ModExpTransform",0,0,4,0), "discretelog":("shape","DiscreteLogTransform",0,0,4,0),
 "prime_index":("shape","PrimeIndexPermute",0,0,1,0), "prime_cascade":("shape","PrimeFactorCascade",0,0,1,0),
 "continued_fraction":("shape","ContinuedFractionTransform",0,0,1,0),
 "stern_brocot":("shape","SternBrocotPermute",0,0,1,0),
 "pqc":("terminal","TransformPQC",0,0,1,0),
 "chacha_aead":("terminal","TransformChaCha20Poly1305",0,0,1,0),
 "stealth_growth":("growth","StealthGrowth",0,0,1,0),
}
_MIXERS = {"xor":"MixerXor","add":"MixerAdd","rotate":"MixerRotate","multiply":"MixerMultiply"}
_GRAY = {"standard":"Standard","shifted":"Shifted","left":"Left","split":"Split","rotated":"Rotated"}
# setting -> (EncryptionSettings field, type, effect live|container|ignored)
_SETTINGS = {
 "scatter_passes":("scatter_passes","int","live"), "shuffle_passes":("shuffle_passes","int","live"),
 "diffusion_rounds":("diffusion_rounds","int","live"), "noise_level":("noise_level","real","live"),
 "enable_rotation":("enable_rotation","bool","live"), "enable_flip":("enable_flip","bool","live"),
 "minimum_encrypted_size":("minimum_encrypted_size","int","live"),
 "shape_coverage":("shape_distribution.coverage_percentage","real","live"),
 "shape_subdivision":("shape_distribution.subdivision_percentage","real","live"),
 "shape_min_size":("shape_distribution.min_subdivision_size","int","live"),
 "shape_max_size":("shape_distribution.max_subdivision_size","int","live"),
 "shape_recursive":("shape_distribution.recursive_subdivisions","bool","live"),
 "shape_depth":("shape_distribution.recursion_depth","int","live"),
 "key_derivation_rounds":("key_derivation_rounds","int","live"), "seed_bytes":("seed_bytes","int","live"),
 "container_chunk_size":("container_chunk_size","int","container"),
 "chunk_size":("chunk_size","int","ignored"), "file_access_mode":("file_access_mode","word","ignored"),
 "parallel_threads":("parallel_threads","int","ignored"), "window_size":("window_size","int","ignored"),
 "stream_buffer_size":("stream_buffer_size","int","ignored"), "read_buffer_size":("read_buffer_size","int","ignored"),
 "preserve_timestamps":("preserve_timestamps","bool","ignored"),
 "enable_avalanche_boost":("enable_avalanche_boost","bool","ignored"),
 "delete_input_after_encryption":("delete_input_after_encryption","bool","ignored"),
 "enable_3d_shapes":("enable_3d_shapes","bool","ignored"), "enable_adaptive_shapes":("enable_adaptive_shapes","bool","ignored"),
 "enable_adaptive_noise":("enable_adaptive_noise","bool","ignored"), "enable_white_noise":("enable_white_noise","bool","ignored"),
 "enable_pink_noise":("enable_pink_noise","bool","ignored"), "enable_brown_noise":("enable_brown_noise","bool","ignored"),
 "enable_gaussian_noise":("enable_gaussian_noise","bool","ignored"), "enable_impulse_noise":("enable_impulse_noise","bool","ignored"),
 "enable_quantum_noise":("enable_quantum_noise","bool","ignored"),
}
_WIDTH_BITS = {"bit1":1,"bit2":2,"bit3":3,"nibble":4,"bit5":5,"bit6":6,"byte":8,
               "word16":16,"word32":32,"word64":64,"block":128}
_WIDTH_ENUM = {"bit1":"BIT_1","bit2":"BIT_2","bit3":"BIT_3","nibble":"NIBBLE","bit5":"BIT_5",
               "bit6":"BIT_6","byte":"BYTE","word16":"WORD16","word32":"WORD32","word64":"WORD64","block":"BLOCK"}
_PRNG_TYPES = {"CryptographicPRNG":"", "GeneticPrng":"genetic_prng::GeneticPrng",
 "LegacyGeneticPrng":"genetic_prng::LegacyGeneticPrng", "EnhancedPrng":"genetic_prng::EnhancedPrng",
 "ChaChaPrng":"genetic_prng::ChaChaPrng", "UltimatePrng":"genetic_prng::UltimatePrng"}
_OUTPUT_TYPES = ("shared","static","c_header","python","tests","console","fileproc","socket",
                 "app","cmake","pkgconfig","sealed")
_HEADER_SET = ("genetic_cipher.hpp","genetic_prng.hpp","genetic_cipher_prng_adapter.hpp",
               "genetic_cipher_prng_interface.hpp","genetic_seed.hpp","pqc_crypto.hpp","gc_libseal.hpp")
_TOOLCHAINS = ("gcc","clang","msvc","emscripten","custom")
_ARCHS = ("x86_64","x86","aarch64","arm64","wasm32","native")
_CHAIN_STAGES = ("keyboard","buffer","pipeline","pool","ext","socket","callback","stdout","stdin","file")
_PARAM_KINDS = ("u64","u32","bool","text","bytes")

class GcError(Exception): pass
class HeaderError(GcError): pass

# ------------------------------------------------------------------- logging --
_log_sink = None; _verbose = False; _warns = 0
def _log(tag, msg):
    global _warns
    if tag == "WARN": _warns += 1
    if tag == "TOOL" and not _verbose:
        if _log_sink: _log_sink.write(msg + "\n")
        return
    line = f"{tag}  {msg}"
    print(line)
    if _log_sink: _log_sink.write(line + "\n"); _log_sink.flush()
def info(m): _log("INFO", m)
def warn(m): _log("WARN", m)
def tool(m): _log("TOOL", m)

# ------------------------------------------------------------------------ IR --
@dataclass
class Op:
    name: str; line: int = 0
    grain: list = field(default_factory=list)
    mixers: list = field(default_factory=list)
    params: dict = field(default_factory=dict)
@dataclass
class Pipeline:
    width: str = "byte"
    modes: list = field(default_factory=list)
    ops: list = field(default_factory=list)
@dataclass
class Cipher:
    name: str; line: int = 0
    pipe: Pipeline = field(default_factory=Pipeline)
    settings: dict = field(default_factory=dict)
@dataclass
class Pool:
    name: str; line: int = 0
    lo: int = 1; hi: int = 4
    selection: str = "random"; rotation: str = "forward"
    traversal: str = "select_one_leaf"; phase: str = "at_leaf"; scope: str = "per_message"
    sequence: list = field(default_factory=list)
    weights: list = field(default_factory=list)
    members: list = field(default_factory=list)
@dataclass
class Param:
    name: str; kind: str; default: str = ""; required: bool = False
@dataclass
class ExtUse:
    name: str; line: int = 0
    options: dict = field(default_factory=dict)
@dataclass
class CppExt:
    name: str; cpp: str = ""
    headers: list = field(default_factory=list)
    init: str = ""
@dataclass
class Stage:
    type: str; opts: dict = field(default_factory=dict)
@dataclass
class Chain:
    name: str; stages: list = field(default_factory=list)
@dataclass
class Routine:
    name: str; chain: str; returns: str = "bytes"
    args: list = field(default_factory=list)
@dataclass
class Spec:
    comment: str = ""
    name: str = "component"; version: str = "1.0.0"; prng: str = "CryptographicPRNG"
    settings: dict = field(default_factory=dict)
    build: dict = field(default_factory=dict)          # normalized toolchain (legacy shape)
    targets: list = field(default_factory=list)
    cpp: list = field(default_factory=list)
    params: list = field(default_factory=list)
    pipeline: Pipeline = field(default_factory=Pipeline)
    ciphers: list = field(default_factory=list)
    pools: list = field(default_factory=list)
    extensions: list = field(default_factory=list)     # Python adapters (ExtUse)
    toolchain: dict = field(default_factory=dict)      # raw yaml toolchain section
    outputs: dict = field(default_factory=dict)        # raw yaml outputs section
    abi: dict = field(default_factory=dict)            # prefix / visibility
    cpp_exts: list = field(default_factory=list)       # CppExt
    chains: list = field(default_factory=list)         # Chain
    routines: list = field(default_factory=list)       # Routine
    application: dict = field(default_factory=dict)    # {name, cpp}

def width_bits(w):
    if w in _WIDTH_BITS: return _WIDTH_BITS[w]
    return int(w) if str(w).isdigit() else 0
def width_expr(w):
    if w in _WIDTH_ENUM: return "gc::BitMode::" + _WIDTH_ENUM[w]
    return f"gc::make_bit_mode({width_bits(w)})"
def _ident(s): return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s or ""))
def _int(s, line, what):
    try:
        v = int(s, 0)
        if v < 0: raise ValueError
        return v
    except ValueError:
        raise GcError(f"line {line}: {what} expects a non-negative integer, got '{s}'")

# ------------------------------------------------------------- legacy parser --
# Kept for --convert: parses the old line-oriented .gc format into the same IR.
def parse_gc(text):
    sp = Spec()
    lead = len(text) - len(text.lstrip(" \t\r\n"))
    if not text.lstrip(" \t\r\n").startswith("/*"):
        raise GcError("line 1: a /* ... */ comment block is required at the top")
    close = text.find("*/", lead)
    if close < 0: raise GcError("unterminated comment block")
    sp.comment = text[lead:close+2]
    lineno = sp.comment.count("\n") + 1
    stack = []; in_cpp = False; cpp_indent = 0
    for raw in text[close+2:].splitlines():
        lineno += 1
        if "\t" in raw: raise GcError(f"line {lineno}: tabs are not allowed")
        body = raw.strip()
        if not body or body.startswith("#"): continue
        indent = len(raw) - len(raw.lstrip(" "))
        def err(m): return GcError(f"line {lineno}: {m}")
        if in_cpp:
            if indent > cpp_indent:
                sp.cpp.append(raw[min(indent, cpp_indent+4):]); continue
            in_cpp = False
        while stack and indent <= stack[-1][0]: stack.pop()
        w = body.split(); head = w[0]
        section = stack[-1][1] if stack else ""
        if indent == 0:
            if head == "component":
                if len(w) < 2: raise err("component needs a name")
                sp.name = w[1]; stack.append([0,"component",-1])
            elif head == "cipher":
                if len(w) < 2: raise err("cipher needs a name")
                sp.ciphers.append(Cipher(w[1], lineno)); stack.append([0,"cipher",-1])
            elif head == "pool":
                if len(w) < 2: raise err("pool needs a name")
                sp.pools.append(Pool(w[1], lineno)); stack.append([0,"pool",-1])
            elif head in ("build","targets","declares","settings","params","pipeline","extensions"):
                stack.append([0,head,-1])
            else: raise err(f"unknown section '{head}'")
            continue
        if section == "component":
            if len(w) < 2: raise err("expected key value")
            if head == "version": sp.version = w[1]
            elif head == "prng": sp.prng = w[1]
            elif head == "seed_bytes": sp.settings["seed_bytes"] = w[1]
            elif head in ("kdf_rounds","key_derivation_rounds"): sp.settings["key_derivation_rounds"] = w[1]
            elif head == "abi": warn(f"line {lineno}: 'abi' is fixed by the generator ({ABI_VERSION}); ignored")
            elif head in ("width","modes"): raise err(f"'{head}' moved into the pipeline section")
            else: raise err(f"unknown component key '{head}'")
        elif section == "extensions":
            if head != "use": raise err("extensions section expects 'use <name> [key value ...]'")
            if len(w) < 2: raise err("use needs an extension name")
            opts = dict(zip(w[2::2], w[3::2]))
            sp.extensions.append(ExtUse(w[1], lineno, opts))
        elif section == "build":
            if len(w) < 2: raise err("expected key value")
            if head in ("include","libpath","link","define"): sp.build.setdefault(head, []).extend(w[1:])
            else: sp.build[head] = w[1:]
        elif section == "targets": sp.targets.append(head)
        elif section == "settings":
            if len(w) < 2: raise err("expected key value")
            sp.settings[head] = w[1]
        elif section == "params":
            if len(w) < 2: raise err("param needs a name and kind")
            p = Param(w[0], w[1])
            if not _ident(p.name): raise err(f"param name '{p.name}' is not an identifier")
            if p.kind not in _PARAM_KINDS: raise err(f"unknown param kind '{p.kind}'")
            if len(w) >= 3 and w[2] == "required": p.required = True
            elif len(w) >= 4 and w[2] == "default":
                p.default = w[3]
                if p.kind in ("text","bytes") and len(p.default) >= 2 and p.default[0] == '"' and p.default[-1] == '"':
                    p.default = p.default[1:-1]
            elif len(w) >= 3: raise err("expected 'required' or 'default <value>'")
            else: p.default = "" if p.kind in ("text","bytes") else "0"
            sp.params.append(p)
        elif section == "declares":
            if head != "cpp": raise err("expected 'cpp'")
            in_cpp = True; cpp_indent = indent
        elif section == "cipher":
            if head in ("settings","pipeline"): stack.append([indent, "c"+head, -1])
            else: raise err(f"unknown cipher key '{head}'")
        elif section == "csettings":
            if len(w) < 2: raise err("expected key value")
            sp.ciphers[-1].settings[head] = w[1]
        elif section == "pool":
            p = sp.pools[-1]
            if head == "seed": warn(f"line {lineno}: pool 'seed' is a runtime argument; ignored")
            elif head == "run":
                if len(w) < 3: raise err("run needs min and max")
                p.lo = _int(w[1], lineno, "run min"); p.hi = _int(w[2], lineno, "run max")
            elif head in ("selection","rotation","traversal","phase","scope"):
                if len(w) != 2: raise err(f"{head} needs exactly one value")
                setattr(p, head, w[1])
            elif head == "sequence":
                p.sequence = [_int(x, lineno, "sequence index") for x in w[1:]]
            elif head == "weights":
                p.weights = [_int(x, lineno, "member weight") for x in w[1:]]
            elif head == "member":
                if len(w) < 2: raise err("member needs a cipher name")
                p.members.append(w[1])
                if len(w) == 4 and w[2] == "weight": p.weights.append(_int(w[3], lineno, "member weight"))
                elif len(w) != 2: raise err("member syntax: member <cipher> [weight <n>]")
            else: raise err(f"unknown pool key '{head}'")
        elif section in ("pipeline","cpipeline"):
            pipe = sp.ciphers[-1].pipe if section == "cpipeline" else sp.pipeline
            if stack[-1][2] >= 0:
                n = pipe.ops[stack[-1][2]]
                if head == "grain": n.grain = w[1:]
                elif head == "mixers": n.mixers = w[1:]
                elif len(w) >= 2: n.params[head] = w[1]
                else: raise err("bad parameter")
            elif head == "width":
                if len(w) < 2: raise err("width needs a value")
                pipe.width = w[1]
            elif head == "modes":
                if len(w) < 2: raise err("modes needs at least one width")
                pipe.modes = w[1:]
            else:
                pipe.ops.append(Op(head, lineno)); stack.append([indent, section, len(pipe.ops)-1])
        else: raise err("stray indented line")
    return sp

# ------------------------------------------------------------ yaml -> spec ----
def _req_map(v, where):
    if not isinstance(v, dict): raise GcError(f"{where}: expected a mapping")
    return v
def _as_list(v):
    if v is None: return []
    return v if isinstance(v, list) else [v]
def _strvals(d): return {str(k): str(v) for k, v in (d or {}).items()}

def _pipe_from_yaml(v, where):
    v = _req_map(v, where)
    pipe = Pipeline()
    pipe.width = str(v.get("width", "byte"))
    pipe.modes = [str(m) for m in _as_list(v.get("modes"))]
    for item in _as_list(v.get("ops")):
        if isinstance(item, str):
            pipe.ops.append(Op(item)); continue
        if not isinstance(item, dict): raise GcError(f"{where}: op must be a name or a mapping")
        if "op" in item:
            name = str(item["op"]); rest = {k: val for k, val in item.items() if k != "op"}
        elif len(item) == 1:
            name = str(next(iter(item))); rest = item[next(iter(item))] or {}
            if not isinstance(rest, dict): rest = {"value": rest}
        else:
            raise GcError(f"{where}: op mapping needs a single op key or an 'op:' field")
        n = Op(name)
        n.grain = [str(g) for g in _as_list(rest.pop("grain", None))]
        n.mixers = [str(m) for m in _as_list(rest.pop("mixers", None))]
        n.params = {str(k): str(val) for k, val in rest.items()}
        pipe.ops.append(n)
    return pipe

_TC_DEFAULT_CXX = {"gcc":"g++","clang":"clang++","msvc":"cl","emscripten":"em++","custom":"c++"}
_TC_DEFAULT_AR  = {"gcc":"ar","clang":"llvm-ar","msvc":"lib","emscripten":"emar","custom":"ar"}

def from_yaml(doc):
    doc = _req_map(doc, "document")
    sp = Spec()
    comp = _req_map(doc.get("component", {}), "component")
    sp.name = str(comp.get("name", "component"))
    sp.version = str(comp.get("version", "1.0.0"))
    sp.prng = str(comp.get("prng", "CryptographicPRNG"))
    desc = comp.get("description", "")
    if desc:
        body = str(desc).rstrip("\n")
        sp.comment = "/*\n" + "\n".join(" * " + l for l in body.splitlines()) + "\n */"
    sp.settings = _strvals(doc.get("settings"))
    for p in _as_list(doc.get("params")):
        p = _req_map(p, "params[]")
        if "name" not in p or "kind" not in p: raise GcError("params[]: needs name and kind")
        kind = str(p["kind"])
        if kind not in _PARAM_KINDS: raise GcError(f"params: unknown kind '{kind}'")
        default = p.get("default", "" if kind in ("text","bytes") else "0")
        sp.params.append(Param(str(p["name"]), kind, str(default), bool(p.get("required", False))))
    # toolchain -> normalized build + raw section
    tc = _req_map(doc.get("toolchain", {}), "toolchain")
    sp.toolchain = dict(tc)
    select = str(tc.get("select", "gcc"))
    comps = _req_map(tc.get("compilers", {}), "toolchain.compilers")
    fam = _req_map(comps.get(select, {}), f"toolchain.compilers.{select}")
    sp.build = {
        "cxx": [str(fam.get("cxx", _TC_DEFAULT_CXX.get(select, "c++")))],
        "ar":  [str(fam.get("ar",  _TC_DEFAULT_AR.get(select, "ar")))],
        "std": [str(tc.get("std", "c++20"))],
        "opt": [str(tc.get("opt", "2"))],
        "include": [str(x) for x in _as_list(tc.get("include"))],
        "libpath": [str(x) for x in _as_list(tc.get("libpath"))],
        "link":    [str(x) for x in _as_list(tc.get("link"))],
        "define":  [str(x) for x in _as_list(tc.get("define"))],
        "static-runtime": ["yes" if tc.get("static_runtime") else "no"],
        "compile-flags": [str(x) for x in _as_list(tc.get("compile_flags"))],
        "link-flags": [str(x) for x in _as_list(tc.get("link_flags"))],
        "select": [select],
    }
    out = _req_map(doc.get("outputs", {}), "outputs")
    sp.outputs = dict(out)
    sp.targets = [str(t) for t in _as_list(out.get("types", ["shared"]))]
    if "pipeline" in doc: sp.pipeline = _pipe_from_yaml(doc["pipeline"], "pipeline")
    for name, cv in _req_map(doc.get("ciphers", {}), "ciphers").items():
        cv = _req_map(cv, f"ciphers.{name}")
        c = Cipher(str(name))
        c.settings = _strvals(cv.get("settings"))
        if "pipeline" in cv: c.pipe = _pipe_from_yaml(cv["pipeline"], f"ciphers.{name}.pipeline")
        sp.ciphers.append(c)
    for name, pv in _req_map(doc.get("pools", {}), "pools").items():
        pv = _req_map(pv, f"pools.{name}")
        p = Pool(str(name))
        for k in ("selection","rotation","traversal","phase","scope"):
            if k in pv: setattr(p, k, str(pv[k]))
        if "run" in pv:
            run = _as_list(pv["run"])
            if len(run) != 2: raise GcError(f"pools.{name}.run: expected [min, max]")
            p.lo, p.hi = int(run[0]), int(run[1])
        p.sequence = [int(x) for x in _as_list(pv.get("sequence"))]
        p.weights = [int(x) for x in _as_list(pv.get("weights"))]
        for m in _as_list(pv.get("members")):
            if isinstance(m, str): p.members.append(m)
            else:
                m = _req_map(m, f"pools.{name}.members[]")
                p.members.append(str(m["cipher"]))
                if "weight" in m: p.weights.append(int(m["weight"]))
        sp.pools.append(p)
    for a in _as_list(doc.get("adapters")):
        a = _req_map(a, "adapters[]")
        sp.extensions.append(ExtUse(str(a["use"]), 0, {str(k): str(v) for k, v in (a.get("options") or {}).items()}))
    for e in _as_list(doc.get("extensions")):
        e = _req_map(e, "extensions[]")
        if "name" not in e or "cpp" not in e: raise GcError("extensions[]: needs name and cpp")
        ce = CppExt(str(e["name"]), str(e["cpp"]))
        ce.headers = [str(h) for h in _as_list(e.get("headers"))]
        ce.init = str(e.get("init", ce.name + "_create"))
        sp.cpp_exts.append(ce)
    proc = _req_map(doc.get("process", {}), "process")
    for ch in _as_list(proc.get("chains")):
        ch = _req_map(ch, "process.chains[]")
        if "name" not in ch: raise GcError("process.chains[]: needs a name")
        chain = Chain(str(ch["name"]))
        for st in _as_list(ch.get("stages")):
            st = _req_map(st, f"process.chains.{chain.name}.stages[]")
            if "type" not in st: raise GcError("chain stage needs a type")
            chain.stages.append(Stage(str(st["type"]), {str(k): v for k, v in st.items() if k != "type"}))
        sp.chains.append(chain)
    for r in _as_list(doc.get("routines")):
        r = _req_map(r, "routines[]")
        if "name" not in r or "chain" not in r: raise GcError("routines[]: needs name and chain")
        sp.routines.append(Routine(str(r["name"]), str(r["chain"]), str(r.get("returns", "bytes")),
                                   _as_list(r.get("args"))))
    app = doc.get("application")
    if app is not None:
        sp.application = _req_map(app, "application")
        if "cpp" not in sp.application: raise GcError("application: needs cpp (the main() source)")
        sp.application.setdefault("name", sp.name + "_app")
    sp.abi = _req_map(doc.get("abi", {}), "abi")
    for l in _as_list(doc.get("declares")): sp.cpp.append(str(l))
    return sp

# ----------------------------------------------------------------- validation --
def _setting_value(spec, k, v):
    fld, ty, eff = spec
    if ty == "bool":
        if v in ("yes","true","1","True"): return "true"
        if v in ("no","false","0","False"): return "false"
        raise GcError(f"setting '{k}' expects yes/no, got '{v}'")
    if ty == "word": return v
    if ty == "real":
        try: d = float(v)
        except ValueError: raise GcError(f"setting '{k}' expects a number, got '{v}'")
        if d < 0: raise GcError(f"setting '{k}' must be non-negative")
        return v
    try: n = int(v, 0)
    except ValueError: raise GcError(f"setting '{k}' expects an integer, got '{v}'")
    if n < 0: raise GcError(f"setting '{k}' must be non-negative")
    return str(n)

def _validate_settings(kv, table):
    for k, v in kv.items():
        if k not in table: raise GcError(f"unknown setting '{k}'")
        val = _setting_value(table[k], k, v)
        if k == "key_derivation_rounds" and int(val) < 1: raise GcError("kdf_rounds must be >= 1")
        if k == "container_chunk_size" and int(val) < 1: raise GcError("container_chunk_size must be >= 1")
        if k == "seed_bytes":
            n = int(val)
            if n and (n & (n-1) or n < 16 or n > 1048576):
                raise GcError(f"seed_bytes must be 0 (auto) or a power of two between 16 and 1048576, got {val}")
    if "shape_min_size" in kv and int(kv["shape_min_size"]) < 2: raise GcError("shape_min_size must be >= 2")
    if "shape_min_size" in kv and "shape_max_size" in kv and int(kv["shape_max_size"]) < int(kv["shape_min_size"]):
        raise GcError("shape_max_size must be >= shape_min_size")

def _bad_width(b): return b < 1 or b > 128 or (b > 64 and b != 128)

def _validate_pipeline(pipe, where, member, ops):
    bits = width_bits(pipe.width)
    if _bad_width(bits):
        raise GcError(f"{where}: width must be 1..64 or 128 (the library rejects 65..127), got '{pipe.width}'")
    if not pipe.ops: raise GcError(f"{where}: pipeline is empty")
    for m in pipe.modes:
        if _bad_width(width_bits(m)): raise GcError(f"{where}: mode width '{m}' must be 1..64 or 128")
    term = growth = False
    for i, n in enumerate(pipe.ops):
        at = f"line {n.line}: " if n.line else ""
        if n.name not in ops:
            raise GcError(at + f"{where}: unknown operation '{n.name}'. An unregistered tag is a silent no-op in both directions.")
        kind, cpp, gr, mx, minb, even = ops[n.name]
        last = i + 1 == len(pipe.ops)
        if n.name == "pqc":
            raise GcError(at + "'pqc' needs ML-KEM key objects that a component cannot carry; use chacha_aead")
        if n.grain and not gr: raise GcError(at + f"'{n.name}' takes no grain list")
        if n.mixers and not mx: raise GcError(at + f"'{n.name}' takes no mixer list")
        for g in n.grain:
            if g not in _GRAY: raise GcError(at + f"unknown gray style '{g}'")
        for m in n.mixers:
            if m not in _MIXERS: raise GcError(at + f"unknown mixer '{m}' (xor add rotate multiply)")
        if bits < minb: raise GcError(at + f"'{n.name}' needs width >= {minb}")
        if even and bits & 1: raise GcError(at + f"'{n.name}' needs an even width")
        if kind == "terminal":
            if member: raise GcError(at + "terminal stages are not allowed in pool member ciphers")
            if term: raise GcError(where + ": only one terminal stage")
            if not last: raise GcError(at + "terminal must be last")
            if bits > 64: raise GcError(where + ": terminal stages are scalar-only (width <= 64)")
            if bits % 8: raise GcError(where + ": terminal stages need a byte-multiple width")
            term = True
        if kind == "growth":
            if member: raise GcError(at + "stealth_growth is not allowed in pool member ciphers")
            if not last: raise GcError(at + "stealth_growth must be last")
            if bits % 8: raise GcError(where + ": stealth_growth needs a byte-multiple width")
            growth = True
    if term and growth: raise GcError(where + ": stealth_growth and terminal cannot both be last")

def validate(sp, ops, settings_table):
    if not _ident(sp.name): raise GcError(f"component name '{sp.name}' is not a valid identifier")
    if sp.prng not in _PRNG_TYPES: raise GcError(f"unknown PRNG '{sp.prng}' (see component.prng)")
    _validate_settings(sp.settings, settings_table)
    _validate_pipeline(sp.pipeline, "component " + sp.name, False, ops)
    member_names = {m for p in sp.pools for m in p.members}
    seen = set()
    for c in sp.ciphers:
        if not _ident(c.name): raise GcError(f"cipher name '{c.name}' is not a valid identifier")
        if c.name in seen: raise GcError(f"duplicate cipher '{c.name}'")
        seen.add(c.name)
        _validate_settings(c.settings, settings_table)
        _validate_pipeline(c.pipe, "cipher " + c.name, c.name in member_names, ops)
    pw = width_bits(sp.pipeline.width)
    pnames = set()
    SEL = {"random","round_robin","shuffle_cycle","weighted_random","sequence"}
    ROT = {"forward","reverse","ping_pong","random_permutation"}
    TRAV = {"select_one_leaf","all_leaves","depth_first","breadth_first"}
    PHASE = {"at_leaf","on_descent","on_return","descent_and_return"}
    SCOPE = {"per_message","per_round","per_chunk","continuous"}
    for p in sp.pools:
        if not _ident(p.name): raise GcError(f"pool name '{p.name}' is not a valid identifier")
        if p.name in pnames: raise GcError(f"duplicate pool '{p.name}'")
        pnames.add(p.name)
        if not p.members: raise GcError(f"pool '{p.name}' has no members")
        if p.lo < 1 or p.hi < p.lo: raise GcError(f"pool '{p.name}': bad run range")
        for val, allowed, what in ((p.selection,SEL,"selection"),(p.rotation,ROT,"rotation"),
                                   (p.traversal,TRAV,"traversal"),(p.phase,PHASE,"phase"),(p.scope,SCOPE,"scope")):
            if val not in allowed: raise GcError(f"pool '{p.name}': unknown {what} '{val}'")
        if p.scope in ("per_chunk","continuous"):
            raise GcError(f"pool '{p.name}': scope '{p.scope}' requires stateful cross-call storage; supported: per_message, per_round")
        if p.phase != "at_leaf":
            raise GcError(f"pool '{p.name}': phase '{p.phase}' requires nested pool members; cipher leaves only")
        if p.traversal != "select_one_leaf" and p.selection != "random":
            raise GcError(f"pool '{p.name}': traversal '{p.traversal}' requires selection 'random'")
        if p.weights:
            if len(p.weights) != len(p.members): raise GcError(f"pool '{p.name}': weights needs one positive weight per member")
            if any(w <= 0 or w > 0xFFFFFFFF for w in p.weights): raise GcError(f"pool '{p.name}': weights must be positive uint32")
        for idx in p.sequence:
            if idx < 0 or idx >= len(p.members): raise GcError(f"pool '{p.name}': sequence index {idx} is outside member list (valid: 0..{len(p.members)-1})")
        for m in p.members:
            found = next((c for c in sp.ciphers if c.name == m), None)
            if not found: raise GcError(f"pool '{p.name}': unknown member cipher '{m}'")
            mw = width_bits(found.pipe.width)
            if max(pw, mw) % min(pw, mw) != 0:
                raise GcError(f"pool '{p.name}' member '{m}': width {mw} cannot re-view the {pw}-bit container")
            if mw != pw: info(f"pool '{p.name}' member '{m}' re-views the {pw}-bit container as {mw}-bit")
    names = set()
    for p in sp.params:
        if not _ident(p.name): raise GcError(f"param name '{p.name}' is not an identifier")
        if p.name in names: raise GcError(f"duplicate param '{p.name}'")
        names.add(p.name)
    for t in sp.targets:
        if t not in _OUTPUT_TYPES: raise GcError(f"unknown output type '{t}' (choose from {', '.join(_OUTPUT_TYPES)})")
    select = sp.build.get("select", ["gcc"])[0]
    if select not in _TOOLCHAINS: raise GcError(f"toolchain.select '{select}' unknown ({', '.join(_TOOLCHAINS)})")
    archs = [str(a) for a in _as_list(sp.toolchain.get("arch", ["x86_64"]))]
    for a in archs:
        if a not in _ARCHS: raise GcError(f"unknown arch '{a}' ({', '.join(_ARCHS)})")
    if select == "emscripten" and any(a != "wasm32" for a in archs):
        raise GcError("toolchain emscripten targets wasm32 only")
    if select == "msvc" and any(a not in ("x86_64","x86","aarch64","arm64") for a in archs):
        raise GcError("msvc archs: x86_64, x86, aarch64/arm64")
    prefix = str(sp.abi.get("prefix", "gc"))
    if not _ident(prefix): raise GcError("abi.prefix must be an identifier")
    if str(sp.abi.get("visibility", "default")) not in ("default","hidden"):
        raise GcError("abi.visibility: default | hidden")
    if "version" in sp.abi and int(sp.abi["version"]) != ABI_VERSION:
        warn(f"abi.version {sp.abi['version']} requested; the generator pins ABI {ABI_VERSION}")
    enames = set()
    for e in sp.cpp_exts:
        if not _ident(e.name): raise GcError(f"extension name '{e.name}' is not an identifier")
        if e.name in enames: raise GcError(f"duplicate extension '{e.name}'")
        enames.add(e.name)
        if not e.cpp.strip(): raise GcError(f"extension '{e.name}': empty cpp block")
        if not _ident(e.init): raise GcError(f"extension '{e.name}': init '{e.init}' is not an identifier")
    cnames = set()
    for ch in sp.chains:
        if not _ident(ch.name): raise GcError(f"chain name '{ch.name}' is not an identifier")
        if ch.name in cnames: raise GcError(f"duplicate chain '{ch.name}'")
        cnames.add(ch.name)
        if not ch.stages: raise GcError(f"chain '{ch.name}' has no stages")
        for i, st in enumerate(ch.stages):
            if st.type not in _CHAIN_STAGES:
                raise GcError(f"chain '{ch.name}': unknown stage type '{st.type}' ({', '.join(_CHAIN_STAGES)})")
            if st.type == "keyboard" and i != 0:
                raise GcError(f"chain '{ch.name}': keyboard must be the first stage (it is the source)")
            if st.type == "stdin" and i != 0:
                raise GcError(f"chain '{ch.name}': stdin must be the first stage")
            if st.type == "pipeline" and str(st.opts.get("direction","encrypt")) not in ("encrypt","decrypt"):
                raise GcError(f"chain '{ch.name}': pipeline direction must be encrypt or decrypt")
            if st.type == "pool":
                if str(st.opts.get("pool","")) not in {p.name for p in sp.pools}:
                    raise GcError(f"chain '{ch.name}': pool stage references unknown pool '{st.opts.get('pool')}'")
            if st.type == "ext" and str(st.opts.get("name","")) not in enames:
                raise GcError(f"chain '{ch.name}': ext stage references unknown extension '{st.opts.get('name')}'")
            if st.type == "socket":
                if "socket" not in sp.targets:
                    raise GcError(f"chain '{ch.name}': socket stages need the 'socket' output type")
                if "host" not in st.opts or "port" not in st.opts:
                    raise GcError(f"chain '{ch.name}': socket stage needs host and port")
            if st.type == "file" and "path" not in st.opts:
                raise GcError(f"chain '{ch.name}': file stage needs a path")
    for r in sp.routines:
        if not _ident(r.name): raise GcError(f"routine name '{r.name}' is not an identifier")
        if r.chain not in cnames: raise GcError(f"routine '{r.name}' references unknown chain '{r.chain}'")
        if r.returns != "bytes": raise GcError(f"routine '{r.name}': only 'bytes' returns are supported (scalars via params)")
        if len(r.args) != 1 or not isinstance(r.args[0], dict) or str(r.args[0].get("kind")) != "bytes":
            raise GcError(f"routine '{r.name}': args must be exactly one bytes input")
    if "app" in sp.targets and not sp.application:
        raise GcError("output type 'app' needs an application: section with cpp main()")
    if "sealed" in sp.targets and "shared" not in sp.targets and "static" not in sp.targets:
        raise GcError("output type 'sealed' needs 'shared' (the library to seal)")

# ------------------------------------------------------- adapters / extensions --
class BaseAdapter:
    """Base adapter for gcgen Python extensions (applied via adapters: use: <name>)."""
    name = ""
    source_dir = None
    def configure(self, options): pass
    def defaults(self): return {}
    def operations(self): return {}
    def settings(self): return {}
    def define(self, spec): pass
    def validate(self, spec): pass
    def headers(self): return []
    def emit(self, spec, out_dir): return []

def load_adapters(dirs):
    sys.modules.setdefault("gcgen", sys.modules[__name__])
    found = {}; seen_files = set(); uniq = []
    for d in dirs:
        rp = Path(d).resolve()
        if rp not in uniq: uniq.append(rp)
    for p in uniq:
        if not p.is_dir(): continue
        for f in sorted(p.glob("*.py")):
            if f.resolve() in seen_files: continue
            seen_files.add(f.resolve())
            modname = f"gc_ext_{f.stem}"
            spec = importlib.util.spec_from_file_location(modname, f)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[modname] = mod
            try: spec.loader.exec_module(mod)
            except Exception as e: raise GcError(f"extension '{f}': import failed: {e}")
            for obj in vars(mod).values():
                if isinstance(obj, type) and issubclass(obj, BaseAdapter) and obj is not BaseAdapter:
                    inst = obj(); inst.source_dir = f.parent
                    name = inst.name or f.stem
                    if name in found: raise GcError(f"duplicate extension name '{name}' ({f})")
                    found[name] = inst
    return found

def apply_extensions(sp, adapters):
    ops = dict(_OPS); table = dict(_SETTINGS); applied = []
    for use in sp.extensions:
        if use.name not in adapters:
            avail = ", ".join(sorted(adapters)) or "(none found)"
            raise GcError(f"adapter '{use.name}' is not available; available: {avail}. Add its directory with --ext-path.")
        ad = adapters[use.name]
        ad.configure(dict(use.options))
        d = ad.defaults() or {}
        for k, v in (d.get("settings") or {}).items(): sp.settings.setdefault(k, str(v))
        for k, v in (d.get("build") or {}).items():
            if k in ("include","libpath","link","define"):
                cur = sp.build.setdefault(k, [])
                for item in (v if isinstance(v, list) else [v]):
                    if str(item) not in cur: cur.append(str(item))
            else: sp.build.setdefault(k, v if isinstance(v, list) else [v])
        for t in (d.get("targets") or []):
            if t not in sp.targets: sp.targets.append(t)
        if "prng" in d and sp.prng == "CryptographicPRNG": sp.prng = d["prng"]
        ops.update(ad.operations() or {})
        table.update(ad.settings() or {})
        ad.define(sp)
        applied.append((use, ad))
    for use, ad in applied: ad.validate(sp)
    return ops, table, applied

# ------------------------------------------------------------------ templates --
def load_templates(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    tpl = dict(re.findall(r'static\s+const\s+char\*\s+(kTpl\w+)\s*=\s*R"GCT\((.*?)\)GCT"\s*;', text, re.S))
    if "kTplCoreHelpers" not in tpl:
        raise HeaderError(f"{path}: no kTplCoreHelpers R\"GCT(...)GCT\" block found")
    return tpl

def fill(t, kv):
    for k, v in kv.items(): t = t.replace(k, v)
    return t

# --------------------------------------------------------------- core emitter --
def _modes_expr(ml):
    if not ml: return "gc::DefaultBitModes"
    return "gc::BitModeList<" + ", ".join(f"gc::bitmode::size<{width_bits(m)}>" for m in ml) + ">"
def _grain_alias(n, tag):
    if not n.grain: return ""
    return f"using grain_{tag} = gc::GrainStore<" + ", ".join("gc::GrayCodeStyle::" + _GRAY[g] for g in n.grain) + ">;"
def _op_type(n, tag, ops):
    kind, cpp, gr, mx, minb, even = ops[n.name]
    base = "gc::" + cpp
    if kind in ("grain","bitwise"): return base + "<" + (f"grain_{tag}" if n.grain else "") + ">"
    if kind == "pack": return base + "<" + ", ".join("gc::" + _MIXERS[m] for m in n.mixers) + ">"
    if kind == "growth": return base + "<" + n.params.get("percent","25") + ">"
    if kind == "terminal": return base + "<>"
    return base
def _emit_alias(o, alias, pipe, prefix, ops):
    for i, n in enumerate(pipe.ops):
        a = _grain_alias(n, prefix + str(i))
        if a: o.append(a)
    o.append(f"using {alias} = gc::GeneticCipherT<{_modes_expr(pipe.modes)}, {width_expr(pipe.width)},")
    for i, n in enumerate(pipe.ops):
        o.append("    " + _op_type(n, prefix + str(i), ops) + ("," if i + 1 < len(pipe.ops) else ""))
    o.append(">;")
def _emit_settings_fn(o, fn, kv, parent, pipe, who, table):
    o.append(f"inline gc::EncryptionSettings {fn}() {{")
    o.append("    gc::EncryptionSettings s" + (f" = {parent}();" if parent else ";"))
    for k, v in kv.items():
        fld, ty, eff = table[k]
        val = _setting_value(table[k], k, v)
        if eff == "ignored":
            warn(f"{who}: setting '{k}' is accepted but not read by the header on the component path; ignored")
            o.append(f"    // s.{fld} = {val};  // not read by genetic_cipher.hpp here")
        elif eff == "live": o.append(f"    s.{fld} = {val};")
    if pipe:
        applied = {}
        def setf(fld, val, n):
            if fld in applied and applied[fld] != val:
                warn(f"{who}: '{n.name}' sets {fld}={val} but another stage set {applied[fld]}; settings are global, last wins")
            applied[fld] = val
            o.append(f"    s.{fld} = {val};")
        for n in pipe.ops:
            if "rounds" in n.params and n.name == "diffuse": setf("diffusion_rounds", n.params["rounds"], n)
            if "passes" in n.params:
                if n.name == "scatter": setf("scatter_passes", n.params["passes"], n)
                if n.name == "shuffle": setf("shuffle_passes", n.params["passes"], n)
            if "level" in n.params and n.name.startswith("noise"): setf("noise_level", n.params["level"], n)
    o.append("    return s;\n}")
def _setting_or(sp, k, d): return sp.settings.get(k, d)

def emit_core(sp, ops, table):
    o = [sp.comment, "// Generated by gcgen (python). Internal core: do not edit.", "#pragma once"]
    selected = ("genetic_cipher::CryptographicPRNG" if sp.prng == "CryptographicPRNG"
                else "genetic_cipher::SelectablePrng<" + _PRNG_TYPES[sp.prng] + ">")
    o += ['#include "genetic_prng.hpp"', '#include "genetic_seed.hpp"',
          '#include "genetic_cipher_prng_adapter.hpp"',
          f"#define GENETIC_CIPHER_PRNG_TYPE {selected}", '#include "genetic_cipher.hpp"',
          "#undef GENETIC_CIPHER_PRNG_TYPE",
          "#include <algorithm>\n#include <array>\n#include <cstring>\n#include <map>\n#include <span>\n"
          "#include <stdexcept>\n#include <string>\n#include <string_view>\n#include <utility>\n#include <vector>",
          "namespace gc = genetic_cipher;", f"using selected_prng_t = {selected};"]
    o += sp.cpp
    o.append(f"namespace {sp.name}_core {{")
    _emit_settings_fn(o, "base_settings", sp.settings, "", None, "component settings", table)
    for c in sp.ciphers: _emit_settings_fn(o, c.name + "_settings", c.settings, "base_settings", c.pipe, "cipher " + c.name, table)
    for c in sp.ciphers: _emit_alias(o, c.name + "_t", c.pipe, c.name + "_", ops)
    _emit_alias(o, "pipeline_t", sp.pipeline, "p_", ops)
    _emit_settings_fn(o, "pipeline_settings", {}, "base_settings", sp.pipeline, "pipeline", table)
    widths = {width_bits(sp.pipeline.width)}
    for p in sp.pools:
        for m in p.members:
            for c in sp.ciphers:
                if c.name == m: widths.add(width_bits(c.pipe.width))
    unit = 16
    for w in widths: unit = math.lcm(unit, w // math.gcd(w, 8))
    aead = any(n.name == "chacha_aead" for n in sp.pipeline.ops)
    aad_index = next((i for i, p in enumerate(sp.params) if p.name == "aad" and p.kind in ("bytes","text")), -1) if aead else -1
    o.append("template<size_t I> struct member;")
    for i, c in enumerate(sp.ciphers):
        o += [f"template<> struct member<{i}> {{", f"    using type = {c.name}_t;",
              f"    static inline const gc::BitMode mode = {width_expr(c.pipe.width)};",
              f"    static gc::EncryptionSettings settings() {{ return {c.name}_settings(); }}", "};"]
    o += [f"inline constexpr size_t kWidthBits = {width_bits(sp.pipeline.width)};",
          f"inline constexpr size_t kUnitBytes = {unit};",
          f"inline constexpr size_t kContainerChunk = {_setting_or(sp,'container_chunk_size','4096')};",
          f"inline constexpr size_t kHandshakeRounds = {_setting_or(sp,'key_derivation_rounds','10000')};",
          f"inline constexpr bool kHasAead = {'true' if aead else 'false'};",
          f"inline constexpr int kAadIndex = {aad_index};",
          f"inline constexpr size_t kParamCount = {len(sp.params)};"]
    names = ", ".join(f'"{p.name}"' for p in sp.params) or '""'
    kcode = {"u64":0,"u32":1,"bool":2,"text":3,"bytes":4}
    kinds = ", ".join(str(kcode[p.kind]) for p in sp.params) or "0"
    reqs = ", ".join("true" if p.required else "false" for p in sp.params) or "false"
    o += [f"inline constexpr const char* kParamName[] = {{{names}}};",
          f"inline constexpr int kParamKind[] = {{{kinds}}};",
          f"inline constexpr bool kParamRequired[] = {{{reqs}}};"]
    schema = ",".join(json.dumps({"i":i,"name":p.name,"kind":p.kind,
                                  **({"required":True} if p.required else {"default":p.default})},
                                 separators=(",",":")) for i, p in enumerate(sp.params))
    o += ["inline const char* params_schema() {", f'    return R"JSON([{schema}])JSON";', "}",
          "inline std::vector<uint8_t> default_param(size_t i) {", "    switch (i) {"]
    for i, p in enumerate(sp.params):
        if p.kind in ("u64","u32"):
            nb = 8 if p.kind == "u64" else 4
            o.append(f"    case {i}: {{ uint64_t v = uint64_t({p.default or '0'}ULL); std::vector<uint8_t> b({nb}); "
                     f"for (unsigned k = 0; k < {nb}; ++k) b[k] = uint8_t(v >> (8 * k)); return b; }}")
        elif p.kind == "bool":
            b = 1 if p.default in ("yes","true","1") else 0
            o.append(f"    case {i}: return std::vector<uint8_t>{{uint8_t({b})}};")
        else:
            esc = p.default.replace("\\", "\\\\").replace('"', '\\"')
            o.append(f'    case {i}: {{ const std::string s = "{esc}"; return std::vector<uint8_t>(s.begin(), s.end()); }}')
    o += ["    default: return {};", "    }", "}"]
    o.append(fill(TEMPLATES["kTplCoreHelpers"], {"@MODE@": width_expr(sp.pipeline.width)}))
    for p in sp.pools:
        idx = [next(k for k, c in enumerate(sp.ciphers) if c.name == m) for m in p.members]
        o.append(f"using pool_{p.name}_t = gc_pool_t<" + ", ".join(map(str, idx)) + ">;")
    o.append(f"}} // namespace {sp.name}_core")
    return "\n".join(o) + "\n"

# ------------------------------------------------- abstract extension interface --
def emit_ext_hpp(sp):
    n = sp.name
    return sp.comment + f"""
// Generated by gcgen: abstract C++ extension interface for {n}.
// YAML extensions: blocks implement IExtension and are compiled into the
// component; hooks are dispatched from the ABI, the process chains and the
// front-ends. ComponentAPI exposes the library (cipher, container, fileapi).
#pragma once
#include "{n}_core.hpp"
#include <memory>
#include <vector>
#include <string>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>

namespace {n}_ext {{
namespace core = {n}_core;
namespace gc = genetic_cipher;
using bytes = std::vector<uint8_t>;

// Facade handed to extensions at attach time: the library's components.
class ComponentAPI {{
    core::creds* k_;
    gc::DirectoryManager dir_;
public:
    explicit ComponentAPI(core::creds* k) : k_(k) {{}}
    core::creds& credentials() {{ return *k_; }}
    gc::DirectoryManager& directory() {{ return dir_; }}          // fileapi metadata
    gc::EncryptionSettings settings() const {{ return core::pipeline_settings(); }}
    std::unique_ptr<gc::container_t> make_container(size_t chunk, gc::BitMode mode) const {{
        return std::unique_ptr<gc::container_t>(new gc::container_t(chunk, mode));
    }}
    bytes encrypt(const bytes& in) const {{ return core::transform(*k_, in, true); }}
    bytes decrypt(const bytes& in) const {{ return core::transform(*k_, in, false); }}
    static bytes read_file(const std::string& p) {{
        std::ifstream f(p, std::ios::binary);
        if (!f) throw std::runtime_error("ext: cannot read " + p);
        return bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    }}
    static void write_file(const std::string& p, const bytes& b) {{
        std::ofstream f(p, std::ios::binary);
        if (!f) throw std::runtime_error("ext: cannot write " + p);
        f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
    }}
    static void log(const char* msg) {{ std::fprintf(stderr, "[{n}] %s\\n", msg); }}
}};

// The abstract interface every YAML C++ extension implements.
// on_plain runs on the plaintext side (before encrypt / after decrypt) and MUST
// be reversible or read-only for round-trips to survive. on_cipher is an
// observation point (const). The remaining hooks are event taps.
class IExtension {{
public:
    virtual ~IExtension() = default;
    virtual const char* ext_name() const = 0;
    virtual void on_attach(ComponentAPI& api) {{ (void)api; }}
    virtual void on_plain(bytes& data, bool forward) {{ (void)data; (void)forward; }}
    virtual void on_cipher(const bytes& data, bool forward) {{ (void)data; (void)forward; }}
    virtual void on_container(gc::container_t& data, bool forward) {{ (void)data; (void)forward; }}
    virtual void on_key(uint32_t key, uint32_t mods) {{ (void)key; (void)mods; }}
    virtual void on_frame(bytes& frame, bool outbound) {{ (void)frame; (void)outbound; }}
    virtual void on_file(const std::string& path, bytes& data, bool forward) {{ (void)path; (void)data; (void)forward; }}
    virtual void on_event(const char* name, const uint8_t* p, size_t n) {{ (void)name; (void)p; (void)n; }}
}};

using factory_t = IExtension* (*)();
class Registry {{
    std::vector<factory_t> factories_;
public:
    static Registry& instance();
    void add(factory_t f) {{ factories_.push_back(f); }}
    const std::vector<factory_t>& factories() const {{ return factories_; }}
}};
using instances = std::vector<std::unique_ptr<IExtension>>;
instances instantiate(ComponentAPI& api);
IExtension* find(instances& v, const char* name);
void dispatch_plain(instances& v, bytes& data, bool fwd);
void dispatch_cipher(instances& v, const bytes& data, bool fwd);
void dispatch_key(instances& v, uint32_t key, uint32_t mods);
void dispatch_frame(instances& v, bytes& frame, bool outbound);
void dispatch_file(instances& v, const std::string& path, bytes& data, bool fwd);
}} // namespace {n}_ext
"""

def emit_ext_cpp(sp):
    n = sp.name
    o = [sp.comment, f'// Generated by gcgen: extension wiring for {n}.', f'#include "{n}_ext.hpp"',
         f"namespace {n}_ext {{",
         "Registry& Registry::instance() { static Registry r; return r; }",
         "instances instantiate(ComponentAPI& api) {",
         "    instances v;",
         "    for (auto f : Registry::instance().factories()) {",
         "        std::unique_ptr<IExtension> e(f());",
         "        if (e) { e->on_attach(api); v.push_back(std::move(e)); }",
         "    }",
         "    return v;",
         "}",
         "IExtension* find(instances& v, const char* name) {",
         "    for (auto& e : v) if (std::string(e->ext_name()) == name) return e.get();",
         "    return nullptr;",
         "}",
         "void dispatch_plain(instances& v, bytes& d, bool f) { for (auto& e : v) e->on_plain(d, f); }",
         "void dispatch_cipher(instances& v, const bytes& d, bool f) { for (auto& e : v) e->on_cipher(d, f); }",
         "void dispatch_key(instances& v, uint32_t k, uint32_t m) { for (auto& e : v) e->on_key(k, m); }",
         "void dispatch_frame(instances& v, bytes& d, bool o) { for (auto& e : v) e->on_frame(d, o); }",
         "void dispatch_file(instances& v, const std::string& p, bytes& d, bool f) { for (auto& e : v) e->on_file(p, d, f); }"]
    for e in sp.cpp_exts:
        o += ["", f"// ---- YAML extension: {e.name} (verbatim) ----", e.cpp.rstrip()]
    o += ["", "// ---- registration ----", "namespace {", "struct registrar {", "    registrar() {",
          "        auto& r = Registry::instance();"]
    for e in sp.cpp_exts:
        o.append(f"        r.add(&{e.init});")
    o += ["    }", "};", "static registrar _registrar;", "} // namespace", f"}} // namespace {n}_ext", ""]
    return "\n".join(o)

# ------------------------------------------------------- component v3 (ABI) ----
# Python-owned template: v2 ABI surface + extension hooks + process chains +
# caller-described routines. Loader/bindings templates are reused from the repo.
TPL_COMPONENT = r'''#include "@NAME@_core.hpp"
#include "@NAME@_ext.hpp"
@SOCKET_INCLUDE@
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
namespace core = @NAME@_core;
namespace ext = @NAME@_ext;

#if defined(_WIN32)
# define GC_EXPORT extern "C" __declspec(dllexport)
#else
# define GC_EXPORT extern "C" __attribute__((visibility("default")))
#endif

enum { GC_OK = 0, GC_TOO_SMALL = 1, GC_EMPTY = -1, GC_FAIL = -2, GC_ARG = -3 };
static thread_local std::string g_err;

@CHAIN_STATE_DECL@

struct gc_handle {
    core::creds k;
    ext::ComponentAPI api;
    ext::instances exts;
    @CHAIN_STATE_MEMBER@
    void (*sink)(void* user, const uint8_t* p, size_t n) = nullptr;
    void* sink_user = nullptr;
    gc_handle() : api(&k) {}
};

GC_EXPORT uint32_t    @PREFIX@_abi_version(void)       { return @ABI@; }
GC_EXPORT const char* @PREFIX@_component_name(void)    { return "@NAME@"; }
GC_EXPORT const char* @PREFIX@_component_version(void) { return "@VERSION@"; }
GC_EXPORT const char* @PREFIX@_prng_name(void)         { return "@PRNG@"; }
GC_EXPORT uint64_t    @PREFIX@_width_bits(void)        { return core::kWidthBits; }
GC_EXPORT uint64_t    @PREFIX@_stage_count(void)       { return core::pipeline_t::operation_count; }
GC_EXPORT const char* @PREFIX@_last_error(void)        { return g_err.c_str(); }
GC_EXPORT const char* @PREFIX@_params_schema(void)     { return core::params_schema(); }

GC_EXPORT void* @PREFIX@_cipher_create(void) {
    try { auto* h = new gc_handle; h->exts = ext::instantiate(h->api); return h; }
    catch (...) { return nullptr; }
}
GC_EXPORT void @PREFIX@_cipher_destroy(void* vh) {
    if (!vh) return;
    auto* h = static_cast<gc_handle*>(vh);
    for (auto* v : {&h->k.pw, &h->k.ep, &h->k.seed}) genetic_seed::secure_zero(v->data(), v->size());
    delete h;
}
GC_EXPORT int @PREFIX@_set_password(void* vh, const uint8_t* p, size_t n) {
    if (!vh || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(vh)->k.pw; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int @PREFIX@_set_electronic_password(void* vh, const uint8_t* p, size_t n) {
    if (!vh || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(vh)->k.ep; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int @PREFIX@_set_seed(void* vh, const uint8_t* p, size_t n) {
    if (!vh || (!p && n)) return GC_ARG;
    auto& v = static_cast<gc_handle*>(vh)->k.seed; if (n == 0) v.clear(); else v.assign(p, p + n); return GC_OK;
}
GC_EXPORT int @PREFIX@_set_param(void* vh, const char* name, const uint8_t* p, size_t n) {
    g_err.clear();
    if (!vh || !name || (!p && n)) return GC_ARG;
    try { core::set_param(static_cast<gc_handle*>(vh)->k, name, p, n); return GC_OK; }
    catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
}

static int finish(const core::bytes& b, uint8_t* out, size_t cap, size_t* n) {
    *n = b.size();
    if (!out || cap < b.size()) return GC_TOO_SMALL;
    if (b.size()) std::memcpy(out, b.data(), b.size());
    return GC_OK;
}
static int crypt(void* vh, const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!vh || !n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) { g_err = "empty input"; return GC_EMPTY; }
    auto* h = static_cast<gc_handle*>(vh);
    try {
        core::bytes src(in, in + inlen), r;
        if (fwd) { ext::dispatch_plain(h->exts, src, true); r = core::transform(h->k, src, true); ext::dispatch_cipher(h->exts, r, true); }
        else     { ext::dispatch_cipher(h->exts, src, false); r = core::transform(h->k, src, false); ext::dispatch_plain(h->exts, r, false); }
        return finish(r, out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}
GC_EXPORT int @PREFIX@_encrypt(void* h, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) { return crypt(h, in, n, out, cap, on, true); }
GC_EXPORT int @PREFIX@_decrypt(void* h, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) { return crypt(h, in, n, out, cap, on, false); }

GC_EXPORT uint64_t @PREFIX@_pool_count(void) { return @POOL_COUNT@; }
GC_EXPORT const char* @PREFIX@_pool_name(uint64_t i) {
    switch (i) {
@POOL_NAMES@
    default: return "";
    }
}
GC_EXPORT uint64_t @PREFIX@_pool_members(uint64_t i) {
    switch (i) {
@POOL_SIZES@
    default: return 0;
    }
}
static int pool_crypt(void* vh, uint64_t which, uint64_t rounds, uint64_t seed,
                      const uint8_t* in, size_t inlen, uint8_t* out, size_t cap, size_t* n, bool fwd) {
    g_err.clear();
    if (!vh || !n || !in) return GC_ARG;
    *n = 0;
    if (inlen == 0) { g_err = "empty input"; return GC_EMPTY; }
    if (rounds == 0) { g_err = "rounds must be >= 1"; return GC_ARG; }
    auto* h = static_cast<gc_handle*>(vh);
    try {
        core::bytes src(in, in + inlen), r;
        if (fwd) ext::dispatch_plain(h->exts, src, true); else ext::dispatch_cipher(h->exts, src, false);
        switch (which) {
@POOL_CASES@
        default: g_err = "no such pool"; return GC_ARG;
        }
        if (fwd) ext::dispatch_cipher(h->exts, r, true); else ext::dispatch_plain(h->exts, r, false);
        return finish(r, out, cap, n);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}
GC_EXPORT int @PREFIX@_pool_encrypt(void* h, uint64_t w, uint64_t r, uint64_t s, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) { return pool_crypt(h, w, r, s, in, n, out, cap, on, true); }
GC_EXPORT int @PREFIX@_pool_decrypt(void* h, uint64_t w, uint64_t r, uint64_t s, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) { return pool_crypt(h, w, r, s, in, n, out, cap, on, false); }

GC_EXPORT uint64_t @PREFIX@_ext_count(void* vh) { return vh ? static_cast<gc_handle*>(vh)->exts.size() : 0; }
GC_EXPORT const char* @PREFIX@_ext_name(void* vh, uint64_t i) {
    if (!vh) return "";
    auto& v = static_cast<gc_handle*>(vh)->exts;
    return i < v.size() ? v[i]->ext_name() : "";
}
GC_EXPORT int @PREFIX@_set_sink(void* vh, void (*cb)(void*, const uint8_t*, size_t), void* user) {
    if (!vh) return GC_ARG;
    auto* h = static_cast<gc_handle*>(vh);
    h->sink = cb; h->sink_user = user; return GC_OK;
}
@CHAIN_PROTOTYPES@
GC_EXPORT int @PREFIX@_on_key(void* vh, uint32_t key, uint32_t mods) {
    g_err.clear();
    if (!vh) return GC_ARG;
    auto* h = static_cast<gc_handle*>(vh);
    try {
        ext::dispatch_key(h->exts, key, mods);
        uint8_t kb[8];
        for (int i = 0; i < 4; ++i) kb[i] = uint8_t(key >> (8 * i));
        for (int i = 0; i < 4; ++i) kb[4 + i] = uint8_t(mods >> (8 * i));
        core::bytes out;
@KEYBOARD_CHAINS@
        return GC_OK;
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

@CHAIN_FUNCS@
GC_EXPORT uint64_t @PREFIX@_chain_count(void) { return @CHAIN_COUNT@; }
GC_EXPORT const char* @PREFIX@_chain_name(uint64_t i) {
    switch (i) {
@CHAIN_NAMES@
    default: return "";
    }
}
GC_EXPORT int @PREFIX@_chain_run(void* vh, uint64_t which, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) {
    g_err.clear();
    if (!vh || !on || (!in && n)) return GC_ARG;
    *on = 0;
    auto* h = static_cast<gc_handle*>(vh);
    try {
        core::bytes r;
        switch (which) {
@CHAIN_CASES@
        default: g_err = "no such chain"; return GC_ARG;
        }
        return finish(r, out, cap, on);
    } catch (const std::exception& e) { g_err = e.what(); return GC_FAIL; }
      catch (...) { g_err = "unknown exception"; return GC_FAIL; }
}

@ROUTINES@
'''

def _csv(values): return "{" + ",".join(map(str, values)) + "}"
_SEL = {"random":0,"round_robin":1,"shuffle_cycle":2,"weighted_random":3,"sequence":4}
_ROT = {"forward":0,"reverse":1,"ping_pong":2,"random_permutation":3}
_TRAV = {"select_one_leaf":0,"all_leaves":1,"depth_first":2,"breadth_first":3}

def _pool_call(sp, p, seed, rounds, fwd):
    scope = 1 if p.scope == "per_round" else 0
    return (f"core::pool_run<core::pool_{p.name}_t>(h->k, {seed}, size_t({rounds}), {p.lo}, {p.hi}, "
            f"{_SEL[p.selection]}, {_ROT[p.rotation]}, {_TRAV[p.traversal]}, {scope}, "
            f"{_csv(p.sequence)}, {_csv(p.weights)}, data, {str(fwd).lower()})")

def _chain_codegen(sp):
    """Return (state_decl, state_member, funcs, cases, names, keyboard_calls)."""
    if not sp.chains:
        return "", "", "", "", "", ""
    ns = sp.name + "_socket"
    decl, funcs, cases, names, kbcalls = [], [], [], [], []
    for i, ch in enumerate(sp.chains):
        has_socket = any(s.type == "socket" for s in ch.stages)
        buf = next((s for s in ch.stages if s.type == "buffer"), None)
        chunk = str(buf.opts.get("chunk", "core::kContainerChunk")) if buf else "core::kContainerChunk"
        mode = width_expr(str(buf.opts.get("width", sp.pipeline.width))) if buf else width_expr(sp.pipeline.width)
        decl.append(f"struct chain_state_{i} {{")
        decl.append("    std::unique_ptr<gc::container_t> buf;")
        decl.append("    core::bytes acc;")
        if has_socket:
            decl.append(f"    std::unique_ptr<{ns}::connection> conn;")
        decl.append("};")
        body = [f"static int chain_run_{i}(gc_handle* h, const uint8_t* in, size_t n, core::bytes& out) {{",
                "    core::bytes data(in, in + n);"]
        for st in ch.stages:
            t = st.opts
            if st.type == "keyboard":
                body.append("    // keyboard source: input bytes are the key event from on_key")
            elif st.type == "stdin":
                body.append("    { core::bytes tmp; int c; while ((c = std::fgetc(stdin)) != EOF) tmp.push_back(uint8_t(c)); data = std::move(tmp); }")
            elif st.type == "buffer":
                flush = str(t.get("flush", 0))
                body += ["    { auto& st = h->chains.c%d;" % i,
                         f"      if (!st.buf) st.buf.reset(new gc::container_t({chunk}, {mode}));",
                         "      st.buf->append_bytes(data.data(), data.size());",
                         f"      if (st.buf->total_bytes() >= size_t({flush})) {{ data = st.buf->to_bytes(); st.buf.reset(); }}",
                         "      else data.clear(); }"]
            elif st.type == "pipeline":
                fwd = str(t.get("direction", "encrypt")) == "encrypt"
                body.append(f"    if (!data.empty()) data = core::transform(h->k, data, {str(fwd).lower()});")
            elif st.type == "pool":
                p = next(p for p in sp.pools if p.name == str(t["pool"]))
                fwd = str(t.get("direction", "encrypt")) == "encrypt"
                seed = str(t.get("seed", 0)); rounds = str(t.get("rounds", p.lo))
                body.append(f"    if (!data.empty()) data = {_pool_call(sp, p, seed, rounds, fwd)};")
            elif st.type == "ext":
                nm = str(t["name"]); hook = str(t.get("hook", "plain"))
                body.append(f'    {{ ext::IExtension* e = ext::find(h->exts, "{nm}"); if (e) {{')
                if hook == "container":
                    body += [f"      auto c = h->api.make_container({chunk}, {mode});",
                             "      c->append_bytes(data.data(), data.size());",
                             "      e->on_container(*c, true); data = c->to_bytes();"]
                elif hook == "cipher":
                    body.append("      e->on_cipher(data, true);")
                else:
                    body.append("      e->on_plain(data, true);")
                body.append("    } }")
            elif st.type == "socket":
                host = str(t["host"]); port = str(t["port"])
                body += ["    { auto& st = h->chains.c%d;" % i,
                         "      if (!st.conn) {",
                         f"        {ns}::config cfg;",
                         "        cfg.password = std::string(h->k.pw.begin(), h->k.pw.end());",
                         "        cfg.electronic = std::string(h->k.ep.begin(), h->k.ep.end());",
                         "        cfg.seed = std::string(h->k.seed.begin(), h->k.seed.end());",
                         f"        st.conn.reset(new {ns}::connection({ns}::connect(cfg, \"{host}\", uint16_t({port}))));",
                         "      }",
                         "      ext::dispatch_frame(h->exts, data, true);",
                         "      st.conn->send(data.data(), data.size()); data.clear(); }"]
            elif st.type == "file":
                path = str(t["path"]); direction = str(t.get("direction", "write"))
                if direction == "read":
                    body += [f'    {{ std::ifstream f("{path}", std::ios::binary);',
                             "      core::bytes tmp((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());",
                             "      data = std::move(tmp);",
                             f'      ext::dispatch_file(h->exts, "{path}", data, false); }}']
                else:
                    body += [f'    {{ ext::dispatch_file(h->exts, "{path}", data, true);',
                             f'      std::ofstream f("{path}", std::ios::binary);',
                             "      f.write(reinterpret_cast<const char*>(data.data()), std::streamsize(data.size())); data.clear(); }"]
            elif st.type == "stdout":
                body.append("    std::fwrite(data.data(), 1, data.size(), stdout); data.clear();")
            elif st.type == "callback":
                body.append("    if (h->sink) h->sink(h->sink_user, data.data(), data.size()); data.clear();")
        body += ["    out = std::move(data);", "    return GC_OK;", "}"]
        funcs.append("\n".join(body))
        cases.append(f"        case {i}: chain_run_{i}(h, in, n, r); break;")
        names.append(f'    case {i}: return "{ch.name}";')
        if ch.stages and ch.stages[0].type == "keyboard":
            kbcalls.append(f"        chain_run_{i}(h, kb, 8, out); out.clear();")
    state_decl = "\n".join(decl) + "\nstruct chains_state {\n" + "\n".join(f"    chain_state_{i} c{i};" for i in range(len(sp.chains))) + "\n};"
    return state_decl, "chains_state chains;", "\n\n".join(funcs), "\n".join(cases), "\n".join(names), "\n".join(kbcalls)

def emit_component(sp):
    prefix = str(sp.abi.get("prefix", "gc"))
    names = sizes = cases = ""
    for i, p in enumerate(sp.pools):
        names += f'    case {i}: return "{p.name}";\n'
        sizes += f"    case {i}: return {len(p.members)};\n"
        scope = 1 if p.scope == "per_round" else 0
        cases += (f"        case {i}: r = core::pool_run<core::pool_{p.name}_t>(h->k, seed, size_t(rounds), "
                  f"{p.lo}, {p.hi}, {_SEL[p.selection]}, {_ROT[p.rotation]}, {_TRAV[p.traversal]}, {scope}, "
                  f"{_csv(p.sequence)}, {_csv(p.weights)}, src, fwd); break;\n")
    state_decl, state_member, funcs, chain_cases, chain_names, kbcalls = _chain_codegen(sp)
    chain_prototypes = "\n".join(
        f"static int chain_run_{i}(gc_handle*, const uint8_t*, size_t, core::bytes&);"
        for i in range(len(sp.chains))
    )
    uses_socket = any(s.type == "socket" for ch in sp.chains for s in ch.stages)
    socket_include = f'#include "{sp.name}_socket.hpp"' if uses_socket else ""
    routines = []
    chain_index = {ch.name: i for i, ch in enumerate(sp.chains)}
    for r in sp.routines:
        ci = chain_index[r.chain]
        routines.append(
            f"GC_EXPORT int {prefix}_{r.name}(void* h, const uint8_t* in, size_t n, uint8_t* out, size_t cap, size_t* on) {{\n"
            f"    return {prefix}_chain_run(h, {ci}, in, n, out, cap, on);\n}}")
    return sp.comment + "\n// Generated by gcgen (python): C ABI + extensions + chains. Do not edit.\n" + fill(TPL_COMPONENT, {
        "@NAME@": sp.name, "@VERSION@": sp.version, "@PRNG@": sp.prng, "@PREFIX@": prefix,
        "@ABI@": str(ABI_VERSION), "@POOL_COUNT@": str(len(sp.pools)),
        "@POOL_NAMES@": names, "@POOL_SIZES@": sizes, "@POOL_CASES@": cases,
        "@SOCKET_INCLUDE@": socket_include, "@CHAIN_STATE_DECL@": state_decl,
        "@CHAIN_STATE_MEMBER@": state_member, "@CHAIN_FUNCS@": funcs,
        "@CHAIN_PROTOTYPES@": chain_prototypes, "@CHAIN_CASES@": chain_cases, "@CHAIN_COUNT@": str(len(sp.chains)),
        "@CHAIN_NAMES@": chain_names, "@KEYBOARD_CHAINS@": kbcalls,
        "@ROUTINES@": "\n".join(routines)})

def _retarget_prefix(text, prefix):
    if prefix != "gc":
        text = text.replace('"gc_', f'"{prefix}_')
    return text

def emit_loader(sp, libfile, fhash, phash, sealed):
    prefix = str(sp.abi.get("prefix", "gc"))
    return _retarget_prefix(sp.comment + f"\n// Generated by gcgen (python): loader for {sp.name}\n" + fill(
        TEMPLATES["kTplLoader"], {"@NAME@":sp.name, "@LIBFILE@":libfile, "@FILEHASH@":fhash,
        "@PLAINHASH@":phash, "@SEALED@":"true" if sealed else "false"}), prefix)

def emit_python(sp, libfile, fhash, phash, sealed):
    prefix = str(sp.abi.get("prefix", "gc"))
    py = "".join("# " + l + "\n" for l in sp.comment.splitlines())
    return _retarget_prefix(py + fill(TEMPLATES["kTplPython"], {"@LIBFILE@":libfile, "@FILEHASH@":fhash,
        "@PLAINHASH@":phash, "@SEALED_PY@":"True" if sealed else "False"}), prefix)

def emit_tests(sp):
    lines = ["template<class K> static void set_required(K& k) {"]
    for p in sp.params:
        if not p.required: continue
        v = {"u64":"uint64_t(1234)", "u32":"std::vector<uint8_t>{0xD2, 0x04, 0, 0}",
             "bool":"std::vector<uint8_t>{1}"}.get(p.kind, 'std::string("required-value")')
        lines.append(f'    k.set_param("{p.name}", {v});')
    lines += ["    (void)k;", "}"]
    return fill(TEMPLATES["kTplTests"], {"@NAME@":sp.name, "@REQUIRED_FN@":"\n".join(lines)})

# ------------------------------------------------------- public C header -------
def emit_c_header(sp):
    prefix = str(sp.abi.get("prefix", "gc"))
    guard = f"{sp.name.upper()}_H"
    L = [sp.comment, f"/* Generated by gcgen: public C ABI for {sp.name} (abi {ABI_VERSION}). */",
         f"#ifndef {guard}", f"#define {guard}", "#include <stddef.h>", "#include <stdint.h>",
         "#if defined(_WIN32)", "# define GC_API __declspec(dllimport)", "#else", "# define GC_API", "#endif",
         '#ifdef __cplusplus', 'extern "C" {', '#endif',
         "enum { GC_OK = 0, GC_TOO_SMALL = 1, GC_EMPTY = -1, GC_FAIL = -2, GC_ARG = -3 };",
         f"GC_API uint32_t {prefix}_abi_version(void);",
         f"GC_API const char* {prefix}_component_name(void);",
         f"GC_API const char* {prefix}_component_version(void);",
         f"GC_API const char* {prefix}_prng_name(void);",
         f"GC_API uint64_t {prefix}_width_bits(void);",
         f"GC_API uint64_t {prefix}_stage_count(void);",
         f"GC_API const char* {prefix}_last_error(void);",
         f"GC_API const char* {prefix}_params_schema(void);",
         f"GC_API void* {prefix}_cipher_create(void);",
         f"GC_API void {prefix}_cipher_destroy(void*);",
         f"GC_API int {prefix}_set_password(void*, const uint8_t*, size_t);",
         f"GC_API int {prefix}_set_electronic_password(void*, const uint8_t*, size_t);",
         f"GC_API int {prefix}_set_seed(void*, const uint8_t*, size_t);",
         f"GC_API int {prefix}_set_param(void*, const char*, const uint8_t*, size_t);",
         f"GC_API int {prefix}_encrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);",
         f"GC_API int {prefix}_decrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);",
         f"GC_API uint64_t {prefix}_pool_count(void);",
         f"GC_API const char* {prefix}_pool_name(uint64_t);",
         f"GC_API uint64_t {prefix}_pool_members(uint64_t);",
         f"GC_API int {prefix}_pool_encrypt(void*, uint64_t, uint64_t, uint64_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*);",
         f"GC_API int {prefix}_pool_decrypt(void*, uint64_t, uint64_t, uint64_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*);",
         f"GC_API uint64_t {prefix}_ext_count(void*);",
         f"GC_API const char* {prefix}_ext_name(void*, uint64_t);",
         f"GC_API int {prefix}_set_sink(void*, void (*)(void*, const uint8_t*, size_t), void*);",
         f"GC_API int {prefix}_on_key(void*, uint32_t, uint32_t);",
         f"GC_API uint64_t {prefix}_chain_count(void);",
         f"GC_API const char* {prefix}_chain_name(uint64_t);",
         f"GC_API int {prefix}_chain_run(void*, uint64_t, const uint8_t*, size_t, uint8_t*, size_t, size_t*);"]
    for r in sp.routines:
        L.append(f"GC_API int {prefix}_{r.name}(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);")
    L += ['#ifdef __cplusplus', '}', '#endif', f"#endif /* {guard} */", ""]
    return "\n".join(L)

def emit_pkgconfig(sp, prefix_dir):
    return (f"# Generated by gcgen\nprefix={prefix_dir}\nexec_prefix=${{prefix}}\n"
            f"libdir=${{exec_prefix}}\nincludedir=${{prefix}}/include\n\n"
            f"Name: {sp.name}\nDescription: genetic_cipher component {sp.name}\n"
            f"Version: {sp.version}\nLibs: -L${{libdir}} -l{sp.name}\n"
            f"Cflags: -I${{includedir}}\n")

def emit_app(sp):
    app = sp.application
    return (sp.comment + f"\n// Generated by gcgen: application {app['name']}\n"
            + f'#include "{sp.name}_core.hpp"\n' + f'#include "{sp.name}_ext.hpp"\n'
            + f"namespace core = {sp.name}_core;\nnamespace ext = {sp.name}_ext;\n"
            + (f"\nnamespace {sp.name}_ext {{\n" + "\n".join(e.cpp for e in sp.cpp_exts) + "\n} // namespace " + sp.name + "_ext\n" if sp.cpp_exts else "")
            + app["cpp"] + "\n")

# --------------------------------------------------------- header arrangement --
def find_header_dir(include_dirs):
    for d in include_dirs:
        if (Path(d) / "genetic_cipher.hpp").is_file(): return Path(d)
    return None

def check_and_arrange_headers(include_dirs, out_include, extra_headers):
    src = find_header_dir(include_dirs)
    if src is None:
        raise HeaderError("no genetic_cipher.hpp on the include path; pass --include DIR (the repo root)")
    missing = [h for h in _HEADER_SET if not (src / h).is_file()]
    if missing: raise HeaderError(f"headers in {src} are incomplete: missing {', '.join(missing)}")
    main = (src / "genetic_cipher.hpp").read_text(encoding="utf-8", errors="replace")
    iface = (src / "genetic_cipher_prng_interface.hpp").read_text(encoding="utf-8", errors="replace")
    seed = (src / "genetic_seed.hpp").read_text(encoding="utf-8", errors="replace")
    problems = []
    if "is_pqc_terminal" not in main:
        problems.append("genetic_cipher.hpp lacks is_pqc_terminal (the std::is_same_v<Operations, TransformPQC> bug). "
                        f"Fix it with:  python gcgen.py --fix-header \"{src / 'genetic_cipher.hpp'}\"")
    if "seed_wide" not in iface: problems.append("genetic_cipher_prng_interface.hpp lacks seed_wide (too old)")
    if "seed_wide" not in main and "SeedMaterial" not in seed: problems.append("genetic_seed.hpp lacks wide-seed support (too old)")
    if problems: raise HeaderError("; ".join(problems))
    out_include.mkdir(parents=True, exist_ok=True)
    arranged = []
    for h in _HEADER_SET:
        shutil.copy2(src / h, out_include / h); arranged.append(h)
    for h in extra_headers:
        cand = [Path(h)] + [Path(d) / h for d in include_dirs]
        found = next((c for c in cand if c.is_file()), None)
        if not found: raise HeaderError(f"extension header '{h}' not found on the include path")
        shutil.copy2(found, out_include / found.name); arranged.append(found.name)
    info(f"arranged {len(arranged)} headers into {out_include}")
    return src, arranged

# ------------------------------------------------------------------ hotfix ----
_TRAITS = """// ---- terminal-stage traits (gcgen hotfix) ----------------------------------
// TransformPQC / TransformChaCha20Poly1305 are class templates; a bare
// template-name is not a valid type argument for std::is_same_v. Pattern-match
// the specialization instead.
template<typename T> struct is_pqc_terminal : std::false_type {};
template<typename G> struct is_pqc_terminal<TransformPQC<G>> : std::true_type {};
template<typename T> struct is_chacha_terminal : std::false_type {};
template<typename G> struct is_chacha_terminal<TransformChaCha20Poly1305<G>> : std::true_type {};

"""
def fix_header(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if "is_pqc_terminal" in text:
        info(f"{p}: already fixed; nothing to do"); return 0
    n1 = len(re.findall(r"std::is_same_v<\s*Operations\s*,\s*TransformPQC\s*>", text))
    n2 = len(re.findall(r"std::is_same_v<\s*Operations\s*,\s*TransformChaCha20Poly1305\s*>", text))
    if n1 + n2 == 0:
        raise GcError(f"{p}: neither broken pattern nor traits found; fix manually")
    text = re.sub(r"std::is_same_v<\s*Operations\s*,\s*TransformPQC\s*>", "is_pqc_terminal<Operations>::value", text)
    text = re.sub(r"std::is_same_v<\s*Operations\s*,\s*TransformChaCha20Poly1305\s*>", "is_chacha_terminal<Operations>::value", text)
    m = re.search(r"template\s*<[^>]*>\s*class\s+GeneticCipherT\s*\{", text)
    if not m: raise GcError(f"{p}: cannot locate the GeneticCipherT definition")
    text = text[:m.start()] + _TRAITS + text[m.start():]
    backup = p.with_suffix(p.suffix + ".bak"); shutil.copy2(p, backup)
    p.write_text(text, encoding="utf-8")
    info(f"{p}: replaced {n1}+{n2} is_same_v sites; traits inserted (backup: {backup})")
    return 0

# --------------------------------------------------------------- toolchain ----
def hash_hex(data):
    framed = struct.pack("<Q", len(b"gc-libseal/v1/hash")) + b"gc-libseal/v1/hash" + struct.pack("<Q", len(data)) + data
    return hashlib.shake_256(framed).hexdigest(32)
def bget(sp, k, d=None):
    v = sp.build.get(k)
    if not v: return d
    return v[0] if isinstance(v, list) else v
def _fam(sp): return bget(sp, "select", "gcc")
def _incs(sp, dir_, include_dirs): return [str(dir_ / "include"), str(dir_)] + [str(d) for d in include_dirs]
def _arch_flags(sp, platform, archs):
    if _fam(sp) in ("gcc","clang","custom"):
        if platform == "macos":
            fl = []
            for a in archs: fl += ["-arch", a]
            return fl
        fl = []
        for a in archs:
            if a == "x86_64": fl += ["-m64"]
            elif a == "x86": fl += ["-m32"]
            elif a == "native": fl += ["-march=native"]
        return fl
    return []
def _links(sp):
    links = list(sp.build.get("link", []))
    if "crypto" not in links: links.append("crypto")
    return links

def _msvc_lib_name(name):
    # OpenSSL's Windows import/static libraries are named libssl.lib and
    # libcrypto.lib; ordinary user libraries retain the conventional name.lib.
    return f"lib{name}.lib" if name in ("ssl", "crypto") else f"{name}.lib"

def shared_cmd(sp, dir_, platform, archs, include_dirs):
    cxx = bget(sp,"cxx","g++"); std = bget(sp,"std","c++20"); opt = bget(sp,"opt","2")
    src = dir_ / f"{sp.name}_component.cpp"
    libname = {"windows": f"{sp.name}.dll", "macos": f"lib{sp.name}.dylib", "wasm": f"{sp.name}.wasm"}.get(platform, f"lib{sp.name}.so")
    out = dir_ / libname
    incs = _incs(sp, dir_, include_dirs); defs = sp.build.get("define", [])
    cflags = sp.build.get("compile-flags", []); lflags = sp.build.get("link-flags", [])
    fam = _fam(sp); af = _arch_flags(sp, platform, archs)
    hidden = str(sp.abi.get("visibility","default")) == "hidden"
    if fam == "msvc":
        cmd = [cxx,"/nologo",f"/std:{std}","/O2" if opt in ("2","3") else "/Od","/EHsc","/LD"]
        cmd += [f"/I{d}" for d in incs] + [f"/D{d}" for d in defs] + cflags + [str(src), f"/Fe:{out}","/link"]
        cmd += [f"/LIBPATH:{d}" for d in sp.build.get("libpath",[])] + [ _msvc_lib_name(l) for l in _links(sp)] + lflags
    elif fam == "emscripten":
        cmd = [cxx,f"-std={std}",f"-O{opt}","-sSIDE_MODULE=1"] + [f"-I{d}" for d in incs] + [f"-D{d}" for d in defs]
        cmd += cflags + [str(src),"-o",str(out)]
        cmd += [f"-L{d}" for d in sp.build.get("libpath", [])]
        cmd += [f"-l{l}" for l in _links(sp)] + lflags
    else:
        cmd = [cxx,f"-std={std}",f"-O{opt}","-fPIC","-dynamiclib" if platform=="macos" else "-shared"]
        if hidden: cmd += ["-fvisibility=hidden"]
        cmd += [f"-I{d}" for d in incs] + [f"-D{d}" for d in defs] + af + cflags + [str(src),"-o",str(out)]
        cmd += [f"-L{d}" for d in sp.build.get("libpath",[])] + [f"-l{l}" for l in _links(sp)] + ["-pthread"] + lflags
        if bget(sp,"static-runtime")=="yes": cmd += ["-static-libgcc","-static-libstdc++"]
    return cmd, libname

def static_cmds(sp, dir_, platform, archs, include_dirs):
    cxx = bget(sp,"cxx","g++"); ar = bget(sp,"ar","ar"); std = bget(sp,"std","c++20"); opt = bget(sp,"opt","2")
    src = dir_ / f"{sp.name}_component.cpp"; obj = dir_ / f"{sp.name}_component.o"
    libname = f"{sp.name}.lib" if _fam(sp)=="msvc" else f"lib{sp.name}.a"
    out = dir_ / libname
    incs = _incs(sp, dir_, include_dirs); defs = sp.build.get("define", []); af = _arch_flags(sp, platform, archs)
    if _fam(sp)=="msvc":
        oc = [cxx,"/nologo",f"/std:{std}","/O2","/EHsc","/c"] + [f"/I{d}" for d in incs] + [f"/D{d}" for d in defs] + [str(src),f"/Fo:{obj}"]
        ac = [ar,"/nologo",f"/OUT:{out}",str(obj)]
    else:
        oc = [cxx,f"-std={std}",f"-O{opt}","-fPIC","-c"] + [f"-I{d}" for d in incs] + [f"-D{d}" for d in defs] + af + [str(src),"-o",str(obj)]
        ac = [ar,"rcs",str(out),str(obj)]
    return oc, ac, libname

def exe_cmd(sp, dir_, platform, archs, include_dirs, src, out, extra):
    cxx = bget(sp,"cxx","g++"); std = bget(sp,"std","c++20"); opt = bget(sp,"opt","2")
    incs = _incs(sp, dir_, include_dirs); defs = sp.build.get("define", []); af = _arch_flags(sp, platform, archs)
    if _fam(sp)=="msvc":
        cmd = [cxx,"/nologo",f"/std:{std}","/O2","/EHsc"] + [f"/I{d}" for d in incs] + [f"/D{d}" for d in defs] + [str(src),f"/Fe:{out}","/link"]
        cmd += [f"/LIBPATH:{d}" for d in sp.build.get("libpath",[])] + [ _msvc_lib_name(l) for l in _links(sp)] + extra
    else:
        cmd = [cxx,f"-std={std}",f"-O{opt}"] + [f"-I{d}" for d in incs] + [f"-D{d}" for d in defs] + af + [str(src),"-o",str(out)]
        cmd += [f"-L{d}" for d in sp.build.get("libpath",[])] + [f"-l{l}" for l in _links(sp)] + ["-pthread"] + extra
    return cmd

def syntax_cmd(sp, dir_, platform, archs, include_dirs, src):
    cxx = bget(sp,"cxx","g++"); std = bget(sp,"std","c++20")
    incs = _incs(sp, dir_, include_dirs); defs = sp.build.get("define", []); af = _arch_flags(sp, platform, archs)
    if _fam(sp)=="msvc":
        return [cxx,"/nologo",f"/std:{std}","/Zs","/EHsc"] + [f"/I{d}" for d in incs] + [f"/D{d}" for d in defs] + [str(src)]
    return [cxx,f"-std={std}","-fsyntax-only"] + [f"-I{d}" for d in incs] + [f"-D{d}" for d in defs] + af + [str(src)]

def run_tool(cmd):
    tool("$ " + (shlex.join(cmd) if os.name != "nt" else subprocess.list2cmdline(cmd)))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        tool(f"compiler not found: {cmd[0]}"); return 127, ""
    out = (r.stdout or "") + (r.stderr or "")
    for line in out.splitlines():
        if line.strip(): tool(line)
    return r.returncode, out

# ------------------------------------------------------------------ sealing ----
# Compiled from the repo's own gc_libseal.hpp so the sealed blob and hash framing
# are exactly what the shipped loader expects (no re-implementation drift).
SEAL_TOOL = r'''#include "gc_libseal.hpp"
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <cstdlib>
static std::vector<uint8_t> read(const char* p) {
    std::ifstream f(p, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::string mode = argv[1];
    if (mode == "hash") { std::cout << gc_libseal::hash_hex(read(argv[2])) << "\n"; return 0; }
    if (mode == "seal" && argc >= 5) {
        const char* key = std::getenv(argv[4]);
        if (!key || !*key) return 3;
        auto plain = read(argv[2]);
        auto blob = gc_libseal::seal(plain, std::string(key));
        std::ofstream o(argv[3], std::ios::binary);
        o.write(reinterpret_cast<const char*>(blob.data()), std::streamsize(blob.size()));
        std::cout << gc_libseal::hash_hex(blob) << "\n" << gc_libseal::hash_hex(plain) << "\n";
        return 0;
    }
    return 2;
}
'''

# ------------------------------------------------------- build description ----
def emit_cmake(sp, dir_, include_dirs):
    t = [x for x in sp.targets if x in _OUTPUT_TYPES] or ["shared"]
    name = sp.name
    L = ["# Generated by gcgen (python). Build description for " + name,
         "cmake_minimum_required(VERSION 3.16)", f"project({name} LANGUAGES CXX)",
         "set(CMAKE_CXX_STANDARD 20)", "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
         "set(CMAKE_POSITION_INDEPENDENT_CODE ON)"]
    openssl_root = sp.toolchain.get("openssl_root")
    if openssl_root:
        L.append(f'set(OPENSSL_ROOT_DIR "{openssl_root}")')
        L.append(f'set(CMAKE_PREFIX_PATH "{openssl_root};${{CMAKE_PREFIX_PATH}}")')
        if sp.toolchain.get("openssl_static"):
            L.append("set(OPENSSL_USE_STATIC_LIBS TRUE)")
    L += ["find_package(OpenSSL 3.5 REQUIRED COMPONENTS SSL Crypto)",
          "find_package(Threads REQUIRED)"]
    srcs = [f"{name}_component.cpp", f"{name}_ext.cpp"]
    targets = []
    if "shared" in t or "sealed" in t:
        L.append(f"add_library({name} SHARED {' '.join(srcs)})")
        targets.append(name)
    if "static" in t:
        L.append(f"add_library({name}_static STATIC {' '.join(srcs)})")
        targets.append(name + "_static")
    exe_targets = {"tests": f"{name}_tests.cpp", "console": f"{name}_console.cpp",
                   "fileproc": f"{name}_files.cpp", "socket": f"{name}_socket_demo.cpp",
                   "app": f"{name}_app.cpp"}
    for kind, src in exe_targets.items():
        if kind not in t:
            continue
        exe = src[:-4]
        L.append(f"add_executable({exe} {src} {name}_ext.cpp)")
        targets.append(exe)
    for target in targets:
        L.append(f'target_include_directories({target} PRIVATE include "${{CMAKE_CURRENT_SOURCE_DIR}}")')
        for d in include_dirs:
            L.append(f'target_include_directories({target} PRIVATE "{d}")')
        for d in sp.build.get("define", []):
            L.append(f"target_compile_definitions({target} PRIVATE {d})")
        for d in sp.build.get("libpath", []):
            L.append(f'target_link_directories({target} PRIVATE "{d}")')
        for flag in sp.build.get("compile-flags", []):
            L.append(f'target_compile_options({target} PRIVATE "{flag}")')
        for flag in sp.build.get("link-flags", []):
            L.append(f'target_link_options({target} PRIVATE "{flag}")')
        L.append(f"target_link_libraries({target} PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${{CMAKE_DL_LIBS}})")
        for lib in sp.build.get("link", []):
            if lib not in ("ssl", "crypto"):
                L.append(f"target_link_libraries({target} PRIVATE {lib})")
    if openssl_root:
        L.append(f'set_property(TARGET {" ".join(targets)} PROPERTY BUILD_RPATH "{Path(openssl_root) / "lib"}")' if targets else "")
    (dir_ / "CMakeLists.txt").write_text("\n".join(x for x in L if x) + "\n", encoding="utf-8")

def describe(sp, dir_, platform, archs, include_dirs, arranged, artifacts):
    cmd, libname = shared_cmd(sp, dir_, platform, archs, include_dirs)
    desc = {
        "generator": {"tool":"gcgen.py","version":TOOL_VERSION,"abi":ABI_VERSION},
        "component": {"name":sp.name,"version":sp.version,"prng":sp.prng,"platform":platform,"arch":archs},
        "abi": {"prefix":str(sp.abi.get("prefix","gc")),"visibility":str(sp.abi.get("visibility","default"))},
        "adapters": [{"name":u.name,"options":u.options} for u in sp.extensions],
        "cpp_extensions": [e.name for e in sp.cpp_exts],
        "chains": [{"name":c.name,"stages":[s.type for s in c.stages]} for c in sp.chains],
        "routines": [r.name for r in sp.routines],
        "targets": [x for x in sp.targets if x in _OUTPUT_TYPES] or ["shared"],
        "settings": sp.settings, "toolchain": sp.toolchain,
        "params": [vars(p) for p in sp.params],
        "pipeline": {"width":sp.pipeline.width,"modes":sp.pipeline.modes,"ops":[vars(n) for n in sp.pipeline.ops]},
        "ciphers": [{"name":c.name,"settings":c.settings,"pipeline":{"width":c.pipe.width,"ops":[vars(n) for n in c.pipe.ops]}} for c in sp.ciphers],
        "pools": [vars(p) for p in sp.pools],
        "headers": arranged, "artifacts": [str(a) for a in artifacts],
        "library": libname, "compile": cmd, "cmake": str(dir_ / "CMakeLists.txt"),
    }
    (dir_ / "component.json").write_text(json.dumps(desc, indent=2) + "\n", encoding="utf-8")
    return desc

# ------------------------------------------------------------------- lint -----
def lint_dir(sp, dir_, platform, archs, include_dirs):
    info(f"lint: syntax-checking emitted sources with {_fam(sp)} (no binaries produced)")
    failures = 0
    tus = [f"{sp.name}_component.cpp"]
    if "app" in sp.targets: tus.append(f"{sp.name}_app.cpp")
    for tgt, src in (("tests",f"{sp.name}_tests.cpp"),("console",f"{sp.name}_console.cpp"),
                     ("fileproc",f"{sp.name}_files.cpp"),("socket",f"{sp.name}_socket_demo.cpp")):
        if tgt in sp.targets: tus.append(src)
    for tu in tus:
        cmd = syntax_cmd(sp, dir_, platform, archs, include_dirs, dir_ / tu)
        rc, out = run_tool(cmd)
        if rc != 0:
            failures += 1
            _log("ERR ", f"lint: {tu} failed syntax check (rc={rc})")
    if "python" in sp.targets:
        pyf = dir_ / f"{sp.name}.py"
        try:
            compile(pyf.read_text(encoding="utf-8"), str(pyf), "exec")
            info(f"lint: {pyf.name} python bindings parse OK")
        except SyntaxError as e:
            failures += 1; _log("ERR ", f"lint: {pyf.name} python syntax error: {e}")
    return failures

# -------------------------------------------------------------- build driver --
def _emit_sources(sp, ops, table, dir_, libname, applied):
    artifacts = []
    def write(name, text):
        (dir_ / name).write_text(text, encoding="utf-8"); artifacts.append(dir_ / name); info(f"wrote {dir_ / name}")
    write(f"{sp.name}_core.hpp", emit_core(sp, ops, table))
    write(f"{sp.name}_ext.hpp", emit_ext_hpp(sp))
    write(f"{sp.name}_ext.cpp", emit_ext_cpp(sp))
    write(f"{sp.name}_component.cpp", emit_component(sp))
    write(f"{sp.name}_loader.hpp", emit_loader(sp, libname, "0"*64, "0"*64, False))
    t = sp.targets
    if "c_header" in t: write(f"{sp.name}.h", emit_c_header(sp))
    if "tests" in t: write(f"{sp.name}_tests.cpp", emit_tests(sp))
    if "console" in t: write(f"{sp.name}_console.cpp", fill(TEMPLATES["kTplConsole"], {"@NAME@":sp.name}))
    if "fileproc" in t: write(f"{sp.name}_files.cpp", fill(TEMPLATES["kTplFiles"], {"@NAME@":sp.name}))
    if "socket" in t:
        write(f"{sp.name}_socket.hpp", fill(TEMPLATES["kTplSocket"], {"@NAME@":sp.name,"@NS@":sp.name+"_socket"}))
        write(f"{sp.name}_socket_demo.cpp", fill(TEMPLATES["kTplSocketDemo"], {"@NAME@":sp.name,"@NS@":sp.name+"_socket"}))
    if "app" in t: write(f"{sp.name}_app.cpp", emit_app(sp))
    if "python" in t: write(f"{sp.name}.py", emit_python(sp, libname, "0"*64, "0"*64, False))
    if "pkgconfig" in t: write(f"{sp.name}.pc", emit_pkgconfig(sp, str(dir_)))
    for _, ad in applied:
        for p in ad.emit(sp, dir_) or []: artifacts.append(Path(p))
    return artifacts, write

def _build_dir(sp, dir_, platform, archs, include_dirs, args, write, libname):
    t = sp.targets
    if "shared" in t or "sealed" in t:
        cmd, _ = shared_cmd(sp, dir_, platform, archs, include_dirs)
        if run_tool(cmd)[0] != 0: _log("ERR ","component build failed"); return 4
        libpath = dir_ / libname
        plain_hash = hash_hex(libpath.read_bytes()); file_hash = plain_hash; sealed = False
        info(f"built {libpath}"); info(f"plain hash {plain_hash}")
        if "sealed" in t:
            key_env = str(sp.outputs.get("sealed", {}).get("key_env", "GC_LIBRARY_KEY"))
            if not os.environ.get(key_env):
                _log("ERR ", f"sealed output needs the library key in ${key_env}"); return 4
            seal_src = dir_ / "gc_seal_tool.cpp"; seal_src.write_text(SEAL_TOOL, encoding="utf-8")
            seal_exe = dir_ / ("gc_seal_tool.exe" if platform=="windows" else "gc_seal_tool")
            if run_tool(exe_cmd(sp, dir_, platform, archs, include_dirs, seal_src, seal_exe, []))[0] != 0:
                _log("ERR ","seal tool build failed"); return 5
            sealed_name = libname + ".gcs"
            rc, out = run_tool([str(seal_exe), "seal", str(libpath), str(dir_ / sealed_name), key_env])
            if rc != 0: _log("ERR ","sealing failed"); return 4
            lines = out.strip().splitlines()
            file_hash, plain_hash = lines[-2], lines[-1]; sealed = True
            if not sp.outputs.get("sealed", {}).get("keep_plain", False): libpath.unlink(missing_ok=True)
            libname = sealed_name
            info(f"sealed {dir_ / sealed_name}")
        write(f"{sp.name}_loader.hpp", emit_loader(sp, libname, file_hash, plain_hash, sealed))
        if "python" in t: write(f"{sp.name}.py", emit_python(sp, libname, file_hash, plain_hash, sealed))
    if "static" in t:
        oc, ac, _ = static_cmds(sp, dir_, platform, archs, include_dirs)
        if run_tool(oc)[0] != 0 or run_tool(ac)[0] != 0: _log("ERR ","static lib build failed"); return 4
    dl = [] if _fam(sp)=="msvc" else ["-ldl"]
    aux = [("tests", f"{sp.name}_tests.cpp", f"{sp.name}_tests", dl),
           ("console", f"{sp.name}_console.cpp", f"{sp.name}_console", dl),
           ("fileproc", f"{sp.name}_files.cpp", f"{sp.name}_files", []),
           ("socket", f"{sp.name}_socket_demo.cpp", f"{sp.name}_socket_demo", []),
           ("app", f"{sp.name}_app.cpp", sp.application.get("name", sp.name+"_app"), [])]
    for tgt, src, out, extra in aux:
        if tgt not in t: continue
        if run_tool(exe_cmd(sp, dir_, platform, archs, include_dirs, dir_ / src, dir_ / out, extra))[0] != 0:
            _log("ERR ", f"{tgt} build failed"); return 5
        if tgt == "tests" and args.run_tests:
            info("running harness")
            if run_tool([str(dir_ / out), str(dir_ / libname), str(dir_ / f"{sp.name}_stats.jsonl")])[0] != 0:
                _log("ERR ","harness reported failures"); return 6
    return 0

def generate(sp, args, adapters):
    ops, table, applied = apply_extensions(sp, adapters)
    validate(sp, ops, table)
    platform = args.platform or str(sp.outputs.get("platform", "auto"))
    if platform == "auto":
        platform = {"darwin":"macos","win32":"windows"}.get(sys.platform, "linux")
    if _fam(sp) == "emscripten": platform = "wasm"
    archs = [str(a) for a in _as_list(sp.toolchain.get("arch", ["x86_64"]))]
    if args.arch: archs = list(args.arch)
    include_dirs = list(args.include) + sp.build.get("include", []) + [str(Path(__file__).resolve().parent), "."]
    extra_headers = [h for _, ad in applied for h in ad.headers()] + [h for e in sp.cpp_exts for h in e.headers]
    outroot = Path(args.out or sp.outputs.get("dir", "build"))
    if platform == "macos" and len(archs) > 1:
        plans = [("universal", archs)]          # one universal binary
    else:
        plans = [(a, [a]) for a in archs]       # one component dir per arch
    info(f"component '{sp.name}' v{sp.version}, width {width_bits(sp.pipeline.width)} bits, "
         f"{len(sp.pipeline.ops)} stages, {len(sp.ciphers)} ciphers, {len(sp.pools)} pools, "
         f"{len(sp.cpp_exts)} cpp-exts, {len(sp.chains)} chains, toolchain {_fam(sp)}, archs {archs}")
    worst = 0
    for label, aa in plans:
        dir_ = outroot / sp.name / f"{platform}-{label}"
        dir_.mkdir(parents=True, exist_ok=True)
        _, arranged = check_and_arrange_headers(include_dirs, dir_ / "include", extra_headers)
        _, libname = shared_cmd(sp, dir_, platform, aa, include_dirs)
        artifacts, write = _emit_sources(sp, ops, table, dir_, libname, applied)
        emit_cmake(sp, dir_, list(args.include) + sp.build.get("include", []))
        describe(sp, dir_, platform, aa, include_dirs, arranged, artifacts)
        info(f"wrote {dir_ / 'component.json'} and {dir_ / 'CMakeLists.txt'}")
        if args.lint:
            fails = lint_dir(sp, dir_, platform, aa, include_dirs)
            worst = max(worst, 7 if fails else 0)
        elif args.build or args.run_tests:
            worst = max(worst, _build_dir(sp, dir_, platform, aa, include_dirs, args, write, libname))
        else:
            info("emit complete (sources + build description). Use --build to compile or --lint to syntax-check.")
    return worst

# ----------------------------------------------------------- yaml conversion --
def _ydumps(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:"); lines.append(_ydumps(v, indent+1))
            elif isinstance(v, str) and "\n" in v:
                lines.append(f"{pad}{k}: |")
                for ln in v.rstrip("\n").split("\n"): lines.append(f"{pad}  {ln}")
            else:
                lines.append(f"{pad}{k}: {_yscalar(v)}")
    elif isinstance(obj, list):
        for it in obj:
            if isinstance(it, dict):
                items = list(it.items())
                k0, v0 = items[0]
                lines.append(f"{pad}- {k0}: {_yscalar(v0)}")
                for k, v in items[1:]:
                    if isinstance(v, (dict, list)) and v:
                        lines.append(f"{pad}  {k}:"); lines.append(_ydumps(v, indent+2))
                    else:
                        lines.append(f"{pad}  {k}: {_yscalar(v)}")
            else:
                lines.append(f"{pad}- {_yscalar(it)}")
    return "\n".join(lines)

def _yscalar(v):
    if v is None: return "null"
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, (int, float)): return str(v)
    s = str(v)
    if s == "" or any(c in s for c in ":#{}[],&*?|>%@`") or s.strip() != s:
        return '"' + s.replace('"', '\\"') + '"'
    return s

def to_yaml(sp):
    desc = sp.comment
    if desc.startswith("/*") and desc.endswith("*/"):
        desc = desc[2:-2].strip()
    doc = {"component": {"name": sp.name, "version": sp.version, "prng": sp.prng}}
    if desc: doc["component"]["description"] = desc
    if sp.settings: doc["settings"] = sp.settings
    if sp.params:
        doc["params"] = [{"name":p.name,"kind":p.kind, **({"required":True} if p.required else {"default":p.default})} for p in sp.params]
    doc["toolchain"] = {"select":"gcc","std":bget(sp,"std","c++20"),"opt":bget(sp,"opt","2"),
                        "arch":["x86_64"],"include":sp.build.get("include",[]),
                        "libpath":sp.build.get("libpath",[]),"link":sp.build.get("link",[]),
                        "define":sp.build.get("define",[]),"static_runtime":bget(sp,"static-runtime")=="yes"}
    doc["outputs"] = {"dir":"build","types":sp.targets or ["shared"]}
    def pipe(p):
        d = {"width":p.width}
        if p.modes: d["modes"] = p.modes
        ops = []
        for n in p.ops:
            if not n.grain and not n.mixers and not n.params: ops.append(n.name)
            else:
                params = {}
                if n.grain: params["grain"] = n.grain
                if n.mixers: params["mixers"] = n.mixers
                params.update(n.params)
                ops.append({n.name: params})
        d["ops"] = ops
        return d
    doc["pipeline"] = pipe(sp.pipeline)
    if sp.ciphers: doc["ciphers"] = {c.name: {"settings":c.settings,"pipeline":pipe(c.pipe)} for c in sp.ciphers}
    if sp.pools:
        pools = {}
        for p in sp.pools:
            pd = {"selection":p.selection,"rotation":p.rotation,"traversal":p.traversal,"scope":p.scope,"run":[p.lo,p.hi]}
            if p.sequence: pd["sequence"] = p.sequence
            pd["members"] = [{"cipher":m, **({"weight":p.weights[i]} if i < len(p.weights) else {})} for i,m in enumerate(p.members)]
            pools[p.name] = pd
        doc["pools"] = pools
    if sp.extensions: doc["adapters"] = [{"use":u.name,"options":u.options} for u in sp.extensions]
    if sp.cpp: doc["declares"] = sp.cpp
    return "# Converted from .gc by gcgen --convert\n" + _ydumps(doc) + "\n"

SCHEMA_EXAMPLE = r'''# cipher.yaml - gcgen v4 component definition (all legacy .gc options preserved)
component:
  name: vault
  version: 2.1.0
  prng: CryptographicPRNG          # or GeneticPrng / EnhancedPrng / ChaChaPrng / UltimatePrng
  description: |
    Copied verbatim into every emitted file as the header comment.

abi:
  prefix: gc                       # export symbol prefix
  visibility: default              # default | hidden
  public_header: true

settings: {diffusion_rounds: 12, seed_bytes: 64, key_derivation_rounds: 200000}

params:
  - {name: aad, kind: bytes, default: vault-v2}
  - {name: rounds, kind: u64, required: true}

toolchain:                         # compiler options / paths / toolchain select live HERE
  select: gcc                      # gcc | clang | msvc | emscripten | custom
  std: c++20
  opt: 2
  arch: [x86_64]                   # x86_64 x86 aarch64 arm64 wasm32 native; macos multi-arch = universal
  compilers:
    gcc: {cxx: g++, ar: ar}
    clang: {cxx: clang++, ar: llvm-ar}
    msvc: {cxx: cl, ar: lib}
  include: [.]
  libpath: []
  link: [ssl]
  define: [GC_HARDENED=1]
  static_runtime: false
  compile_flags: []
  link_flags: []
  per_platform:
    windows: {link: [ws2_32]}
    macos: {arch: [x86_64, arm64]}

outputs:
  dir: build
  platform: auto                   # auto | linux | macos | windows
  types: [shared, static, c_header, python, tests, console, fileproc, socket, app, cmake, pkgconfig, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}

pipeline:
  width: byte
  modes: [byte, word16]
  ops:
    - shuffle: {grain: [standard, shifted], passes: 4}
    - diffuse: {rounds: 20}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead

ciphers:
  fast: {settings: {}, pipeline: {width: byte, ops: [shuffle, mix]}}
  deep: {pipeline: {width: word16, ops: [arith_add, arith_mul]}}

pools:
  primary:
    selection: weighted_random
    rotation: random_permutation
    run: [1, 4]
    members: [{cipher: fast, weight: 1}, {cipher: deep, weight: 5}]

# Optional Python adapters can be added with --ext-path; this stock example
# intentionally has no adapter dependency so it runs from a clean checkout.

extensions:                        # C++ extensions wired through the abstract IExtension interface
  - name: keytap
    headers: []                    # extra headers to arrange into include/
    init: keytap_create            # factory returning IExtension* (default <name>_create)
    cpp: |
      struct KeyTap : IExtension {
          const char* ext_name() const override { return "keytap"; }
          void on_key(uint32_t key, uint32_t mods) override { /* ... */ }
      };
      IExtension* keytap_create() { return new KeyTap; }

process:                           # process chains: the routine the component provides
  chains:
    - name: kb_socket
      stages:
        - {type: keyboard}                       # source: fed by gc_on_key / keyboard callback
        - {type: buffer, chunk: 4096, width: byte, flush: 64}   # container input mechanism
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9000}

routines:                          # exported ABI entry points bound to chains
  - {name: stream, chain: kb_socket, returns: bytes, args: [{name: input, kind: bytes}]}

application:                       # for the 'app' output type: a real multi-platform program
  name: vault_app
  cpp: |
    int main() { /* uses core:: and ext:: */ return 0; }
'''

# ---------------------------------------------------------------------- CLI --
TEMPLATES = {}
def main(argv=None):
    global _log_sink, _verbose, TEMPLATES
    ap = argparse.ArgumentParser(prog="gcgen", description="genetic_cipher component factory (YAML-driven)")
    ap.add_argument("--input", help="cipher.yaml definition file")
    ap.add_argument("--yaml", help="inline YAML definition text")
    ap.add_argument("--out", help="override outputs.dir")
    ap.add_argument("--include", action="append", default=[], help="header search dir (repeatable)")
    ap.add_argument("--ext-path", action="append", default=[], help="Python adapter directory (repeatable)")
    ap.add_argument("--platform", help="override outputs.platform")
    ap.add_argument("--arch", action="append", help="override toolchain.arch (repeatable)")
    ap.add_argument("--build", action="store_true", help="compile the components after emitting")
    ap.add_argument("--run-tests", action="store_true", help="build and run the harness (implies --build)")
    ap.add_argument("--lint", action="store_true", help="syntax-check with the toolchain, no binaries; transcript to log")
    ap.add_argument("--emit-only", action="store_true", help="sources + descriptions only (default)")
    ap.add_argument("--log", help="append log / lint transcript to FILE")
    ap.add_argument("--verbose", action="store_true", help="echo compiler output")
    ap.add_argument("--list-extensions", action="store_true", help="list discoverable Python adapters and exit")
    ap.add_argument("--fix-header", metavar="HPP", help="patch genetic_cipher.hpp (is_pqc_terminal hotfix) and exit")
    ap.add_argument("--convert", metavar="GC", help="convert a legacy .gc file to YAML and exit")
    ap.add_argument("--print-schema", action="store_true", help="print an annotated cipher.yaml example and exit")
    ap.add_argument("--fetch-openssl", action="store_true", help="download, verify, build and install OpenSSL 3.5 LTS before building the component")
    ap.add_argument("--openssl-version", default=OPENSSL_DEFAULT_VERSION, help=f"OpenSSL 3.5.x release to build (default: {OPENSSL_DEFAULT_VERSION})")
    ap.add_argument("--openssl-prefix", default=".gcgen/deps/openssl", help="OpenSSL installation prefix (also used with --openssl-prefix-only)")
    ap.add_argument("--openssl-cache", default=".gcgen/cache/openssl", help="cache directory for the verified OpenSSL source archive")
    ap.add_argument("--openssl-sha256", help="explicit trusted SHA-256 for the OpenSSL archive; otherwise fetch the official release sidecar")
    ap.add_argument("--openssl-jobs", type=int, help="parallel OpenSSL build jobs (default: CPU count)")
    ap.add_argument("--openssl-static-only", action="store_true", help="build OpenSSL static libraries only")
    ap.add_argument("--openssl-force", action="store_true", help="force OpenSSL reconfiguration/rebuild")
    ap.add_argument("--openssl-prefix-only", action="store_true", help="use an existing OpenSSL prefix without downloading")
    ap.add_argument("--openssl-only", action="store_true", help="build/configure OpenSSL and exit without generating a component")
    ap.add_argument("--version", action="version", version=f"gcgen {TOOL_VERSION} (abi {ABI_VERSION})")
    args = ap.parse_args(argv)
    _verbose = args.verbose
    if args.log: _log_sink = open(args.log, "a", encoding="utf-8")
    try:
        if args.print_schema:
            print(SCHEMA_EXAMPLE); return 0
        openssl_prefix = None
        if args.openssl_prefix_only:
            openssl_prefix = Path(args.openssl_prefix).expanduser().resolve()
            if not (openssl_prefix / "include/openssl/opensslv.h").is_file():
                raise OpenSSLBuildError(f"OpenSSL headers not found under {openssl_prefix}; use --fetch-openssl or install OpenSSL 3.5+")
        if args.openssl_only:
            if args.fetch_openssl:
                openssl_prefix = build_openssl(args.openssl_version, args.openssl_prefix,
                    args.openssl_cache, args.openssl_jobs, args.openssl_sha256,
                    args.openssl_static_only, args.openssl_force)
            elif openssl_prefix is not None:
                configure_openssl_prefix(openssl_prefix)
            else:
                raise OpenSSLBuildError("--openssl-only requires --fetch-openssl or --openssl-prefix-only")
            info(f"OpenSSL dependency ready at {openssl_prefix}")
            return 0
        if args.fix_header: return fix_header(args.fix_header)
        if args.convert:
            sp = parse_gc(Path(args.convert).read_text(encoding="utf-8"))
            print(to_yaml(sp)); return 0
        ext_dirs = list(args.ext_path)
        if args.input: ext_dirs.append(str(Path(args.input).resolve().parent / "extensions"))
        ext_dirs += [str(Path.cwd() / "extensions"), str(Path(__file__).resolve().parent / "extensions")]
        adapters = load_adapters(ext_dirs)
        if args.list_extensions:
            for name, ad in sorted(adapters.items()):
                print(f"{name:20s} {type(ad).__name__}  ({getattr(ad,'source_dir','')})")
            if not adapters: print("(no adapters found; add directories with --ext-path)")
            return 0
        if args.yaml: text = args.yaml
        elif args.input: text = Path(args.input).read_text(encoding="utf-8")
        else: ap.print_usage(); return 2
        tpl_path = None
        for d in list(args.include) + [str(Path(__file__).resolve().parent), "."]:
            if (Path(d) / "gcgen_templates.hpp").is_file(): tpl_path = Path(d) / "gcgen_templates.hpp"; break
        if not tpl_path: raise HeaderError("gcgen_templates.hpp not found; pass --include DIR (the repo root)")
        TEMPLATES = load_templates(tpl_path)
        sp = from_yaml(yaml_load(text))
        if args.fetch_openssl:
            selected = str(sp.build.get("select", ["gcc"])[0])
            declared_platform = str(args.platform or sp.outputs.get("platform", "auto"))
            host_platform = {"darwin": "macos", "win32": "windows"}.get(sys.platform, "linux")
            declared_arches = [str(x) for x in (args.arch or _as_list(sp.toolchain.get("arch", [platform.machine().lower()]))) ]
            host_arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "aarch64", "i386": "x86", "i686": "x86"}.get(platform.machine().lower(), platform.machine().lower())
            if selected in ("emscripten", "custom") or (declared_platform not in ("auto", host_platform)) or any(a not in ("native", host_arch) for a in declared_arches):
                raise OpenSSLBuildError("--fetch-openssl builds for the local host only; for cross-compilation, build OpenSSL for the target and use --openssl-prefix-only")
            openssl_prefix = build_openssl(args.openssl_version, args.openssl_prefix,
                args.openssl_cache, args.openssl_jobs, args.openssl_sha256,
                args.openssl_static_only, args.openssl_force)
        if openssl_prefix is not None:
            configure_openssl_prefix(openssl_prefix, sp)
            # Also pass the prefix to header arrangement and generated CMake.
            if str(openssl_prefix / "include") not in args.include:
                args.include.append(str(openssl_prefix / "include"))
        return generate(sp, args, adapters)
    except HeaderError as e:
        _log("ERR ", str(e)); return 3
    except GcError as e:
        _log("ERR ", str(e)); return 1
    except OpenSSLBuildError as e:
        _log("ERR ", str(e)); return 4
    except subprocess.CalledProcessError as e:
        _log("ERR ", f"OpenSSL/build command failed with exit code {e.returncode}"); return 4
    except tarfile.TarError as e:
        _log("ERR ", f"OpenSSL source archive is invalid: {e}"); return 4
    except FileNotFoundError as e:
        _log("ERR ", str(e)); return 1

if __name__ == "__main__":
    sys.exit(main())
