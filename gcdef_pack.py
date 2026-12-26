#!/usr/bin/env python3
"""
gcdef_pack.py — compact, dictionary-compress, gzip, and encrypt gcgen
YAML definitions as .gcdef / .gcdef.enc

New in v2:
  * Internal dictionary: repeated names (cipher names, pool names, member
    names, etc.) are collected into a dictionary embedded in the archive.
    Every occurrence becomes a compact dictionary ID.
  * Bitpacking: integers use compact varint; small ints cost 1 byte.
    Dictionary IDs use the minimum width for the dictionary size.
  * Gzip: the archive is gzipped before writing (outer magic GZD1).
    Encrypted archives are gzipped then encrypted (outer magic GZE1).

Usage:
  python gcdef_pack.py pack   cipher.yaml -o cipher.gcdef
  python gcdef_pack.py pack   cipher.yaml --encrypt --bootstrap-lib lib.so -o cipher.gcdef.enc
  python gcdef_pack.py unpack cipher.gcdef -o restored.yaml
  python gcdef_pack.py run    cipher.gcdef --gcgen tools/gcgen.py --build
  python gcdef_pack.py info   cipher.gcdef
"""

import sys
import os
import re
import json
import gzip
import struct
import ctypes
import subprocess
import tempfile
import argparse
import hashlib
from collections import Counter
from pathlib import Path

try:
    import yaml
except ImportError:
    print("PyYAML required: pip install pyyaml", file=sys.stderr)
    sys.exit(1)


# ============================================================
# Constants
# ============================================================

DEFAULT_VOCAB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "gcdef_vocab.json")

MAGIC_GZ_PLAIN = b"GZD1"   # gzipped plain archive
MAGIC_GZ_ENC   = b"GZE1"   # gzipped encrypted archive
MAGIC_RAW      = b"GCD2"   # uncompressed inner archive (inside gzip)
MAGIC_RAW_ENC  = b"GCE1"   # uncompressed wrapper (used by bootstrap)
INNER_VERSION  = 3         # bumped from 2 for dictionary + bitpack
ENC_VERSION    = 1

# Type codes
T_NULL      = 0
T_BOOL      = 1
T_INT       = 2
T_FLOAT     = 3
T_STR       = 4
T_LIST      = 5
T_DICT      = 6
T_VOCAB     = 7
T_CPP       = 8
T_DICT_REF  = 9    # reference to internal dictionary entry

INLINE_TAG  = 255

CPP_BLOCK_KEYS     = {"cpp"}
CPP_LINE_LIST_KEYS = {"declares"}
_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.MULTILINE)

# Keys whose string values should be collected into the internal dictionary
# when they are repeated. These are the "named entities" in a gcgen definition.
DICT_KEY_CANDIDATES = {
    "name", "cipher", "pool", "chain", "routine", "ext", "extension",
    "member", "members", "stage", "type",
}

# Keys whose list-of-string values are references to named entities
# (e.g. pools.members: [fast, wide]).
DICT_REF_LIST_KEYS = {"members", "ciphers", "pools"}


# ============================================================
# Vocabulary (external file)
# ============================================================

VOCAB = {}
REVERSE_VOCAB = {}

def load_vocab(path):
    global VOCAB, REVERSE_VOCAB
    with open(path, "r", encoding="utf-8") as f:
        v = json.load(f)
    if v.get("version") != 1:
        raise ValueError(f"unsupported vocab version: {v.get('version')}")
    ordered = list(dict.fromkeys(
        v.get("operations", []) +
        v.get("settings_keys", []) +
        v.get("top_keys", []) +
        v.get("pool_keys", []) +
        v.get("enum_values", [])
    ))
    if len(ordered) > 254:
        raise RuntimeError(f"vocabulary has {len(ordered)} entries; max 254")
    VOCAB = {s: i + 1 for i, s in enumerate(ordered)}
    REVERSE_VOCAB = {i + 1: s for i, s in enumerate(ordered)}


# ============================================================
# Varint / zigzag (bitpacking helpers)
# ============================================================

def _varint_encode(n):
    """Unsigned LEB128. Small values (0-63) cost 1 byte."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def _varint_decode(buf, pos):
    shift = 0
    result = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7

def _zigzag_encode(n):
    return (n << 1) ^ (n >> 63)

def _zigzag_decode(z):
    return (z >> 1) ^ -(z & 1)


# ============================================================
# C++ include extraction / inlining (unchanged from v1)
# ============================================================

def _extract_includes(text, base_dir):
    mapping = {}
    for m in _INCLUDE_RE.finditer(text):
        delim, path = m.group(1), m.group(2)
        cand = os.path.normpath(os.path.join(base_dir, path))
        if os.path.isfile(cand):
            try:
                with open(cand, "r", encoding="utf-8") as f:
                    mapping[path] = f.read()
            except (UnicodeDecodeError, OSError):
                pass
    return mapping

def _inline_block(text, include_map):
    if not include_map:
        return text
    def repl(m):
        delim, path = m.group(1), m.group(2)
        if path in include_map:
            return f"// --- inlined from {path} ---\n" + \
                   include_map[path] + f"\n// --- end {path} ---"
        return m.group(0)
    return _INCLUDE_RE.sub(repl, text)

def _encode_cpp_payload(text, inc_map):
    body = text.encode("utf-8")
    parts = [_varint_encode(len(body)) + body]
    parts.append(_varint_encode(len(inc_map)))
    for p, c in inc_map.items():
        pb, cb = p.encode("utf-8"), c.encode("utf-8")
        parts.append(_varint_encode(len(pb)) + pb)
        parts.append(_varint_encode(len(cb)) + cb)
    return _varint_encode(len(parts)) + b"".join(parts)


# ============================================================
# Dictionary collection pass
# ============================================================

class DictCollector:
    """Walk the YAML structure and collect repeated name-like strings.

    Strategy:
      * Walk every dict. For keys in DICT_KEY_CANDIDATES (name, cipher,
        pool, etc.), if the value is a string, count it.
      * Walk list values under DICT_REF_LIST_KEYS (members, ciphers, pools)
        and count string elements.
      * After counting, any string that appears more than once AND is not
        already a vocabulary entry is a dictionary candidate.
    """
    def __init__(self):
        self.counts = Counter()

    def walk(self, node, parent_key=None):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in DICT_KEY_CANDIDATES and isinstance(v, str):
                    self.counts[v] += 1
                elif k in DICT_REF_LIST_KEYS and isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            self.counts[item] += 1
                self.walk(v, parent_key=k)
        elif isinstance(node, list):
            for item in node:
                self.walk(item, parent_key=parent_key)

    def build(self):
        # Only strings that appear more than once and are not in the
        # top-level vocabulary become dictionary entries.
        entries = [s for s, c in self.counts.items()
                   if c > 1 and s not in VOCAB]
        # Deterministic ordering: sort alphabetically
        entries.sort()
        return entries


# ============================================================
# Encoder (v2: dictionary + bitpack)
# ============================================================

class Encoder:
    def __init__(self, dict_entries, base_dir):
        self.dict_entries = dict_entries
        self.dict_index = {s: i for i, s in enumerate(dict_entries)}
        self.base_dir = base_dir
        # Dictionary ID width: 1 byte if <=255 entries, else 2
        self.dict_id_width = 1 if len(dict_entries) <= 255 else 2

    def encode(self, data):
        """Encode the whole YAML dict to bytes (inner, uncompressed)."""
        if not isinstance(data, dict):
            raise ValueError("YAML root must be a mapping")
        body = bytearray()
        body += MAGIC_RAW
        body += bytes([INNER_VERSION])
        # Dictionary block: count + entries
        body += _varint_encode(len(self.dict_entries))
        for entry in self.dict_entries:
            eb = entry.encode("utf-8")
            body += _varint_encode(len(eb)) + eb
        # Top-level key count
        body += struct.pack("<H", len(data))
        # Top-level records
        for k, v in data.items():
            body += self._encode_key(k)
            body += self._encode_record(v, key=k)
        return bytes(body)

    def _encode_key(self, k):
        if k in VOCAB:
            tag_bytes = bytes([VOCAB[k]])
        else:
            raw = str(k).encode("utf-8")
            tag_bytes = bytes([INLINE_TAG]) + _varint_encode(len(raw)) + raw
        return _varint_encode(len(tag_bytes)) + tag_bytes

    def _encode_record(self, val, key=None):
        # C++ block with includes
        if isinstance(val, str) and key in CPP_BLOCK_KEYS:
            inc_map = _extract_includes(val, self.base_dir)
            if inc_map:
                payload = _encode_cpp_payload(val, inc_map)
                return bytes([T_CPP]) + _varint_encode(len(payload)) + payload
        # Dictionary reference (repeated name)
        if isinstance(val, str) and val in self.dict_index:
            entry = self.dict_index[val]
            if self.dict_id_width == 1:
                return bytes([T_DICT_REF, entry])
            else:
                return bytes([T_DICT_REF]) + struct.pack("<H", entry)
        t, payload = self._encode_value(val, key=key)
        if t == T_VOCAB:
            return bytes([t]) + payload
        return bytes([t]) + _varint_encode(len(payload)) + payload

    def _encode_value(self, val, key=None):
        if val is None:
            return T_NULL, b""
        if isinstance(val, bool):
            return T_BOOL, bytes([1 if val else 0])
        if isinstance(val, int):
            return T_INT, _varint_encode(_zigzag_encode(val))
        if isinstance(val, float):
            return T_FLOAT, struct.pack("<d", val)
        if isinstance(val, str):
            if val in VOCAB:
                return T_VOCAB, bytes([VOCAB[val]])
            raw = val.encode("utf-8")
            return T_STR, _varint_encode(len(raw)) + raw
        if isinstance(val, list):
            if key in CPP_LINE_LIST_KEYS:
                text = "\n".join(val)
                inc_map = _extract_includes(text, self.base_dir)
                return T_CPP, _encode_cpp_payload(text, inc_map)
            parts = [self._encode_record(item, key=key) for item in val]
            return T_LIST, _varint_encode(len(val)) + b"".join(parts)
        if isinstance(val, dict):
            parts = []
            for k, v in val.items():
                parts.append(self._encode_key(k))
                parts.append(self._encode_record(v, key=k))
            return T_DICT, _varint_encode(len(val)) + b"".join(parts)
        raise TypeError(f"Unsupported type: {type(val)}")


# ============================================================
# Decoder (v2)
# ============================================================

class Decoder:
    def __init__(self, dict_entries, sidecar_dir=None, inline_includes=True):
        self.dict_entries = dict_entries
        self.sidecar_dir = sidecar_dir
        self.inline_includes = inline_includes

    def decode(self, buf):
        if buf[:4] != MAGIC_RAW:
            raise ValueError(f"bad inner magic: {buf[:4]!r}")
        version = buf[4]
        if version != INNER_VERSION:
            raise ValueError(f"unsupported inner version: {version}")
        pos = 5
        # Dictionary block
        n_dict, pos = _varint_decode(buf, pos)
        # The dictionary entries were already parsed by unpack_archive_bytes
        # and passed to the constructor; skip past them here.
        for _ in range(n_dict):
            ln, pos = _varint_decode(buf, pos)
            pos += ln
        # Top-level key count
        count = struct.unpack("<H", buf[pos:pos + 2])[0]
        pos += 2
        data = {}
        for _ in range(count):
            key, pos = self._decode_key(buf, pos)
            val, pos = self._decode_record(buf, pos)
            data[key] = val
        if pos != len(buf):
            raise ValueError(f"trailing bytes: {len(buf) - pos}")
        return data

    def _decode_key(self, buf, pos):
        klen, pos = _varint_decode(buf, pos)
        kraw = buf[pos:pos + klen]
        pos += klen
        if kraw[0] == INLINE_TAG:
            kl, kp = _varint_decode(kraw, 1)
            return kraw[kp:kp + kl].decode("utf-8"), pos
        return REVERSE_VOCAB[kraw[0]], pos

    def _decode_record(self, buf, pos):
        t = buf[pos]
        pos += 1
        if t == T_DICT_REF:
            if len(self.dict_entries) <= 255:
                idx = buf[pos]
                pos += 1
            else:
                idx = struct.unpack("<H", buf[pos:pos + 2])[0]
                pos += 2
            return self.dict_entries[idx], pos
        if t == T_NULL:
            return None, pos
        if t == T_BOOL:
            return (buf[pos] != 0), pos + 1
        if t == T_VOCAB:
            tag = buf[pos]
            if tag == INLINE_TAG:
                ln, p = _varint_decode(buf, pos + 1)
                return buf[p:p + ln].decode("utf-8"), p + ln
            return REVERSE_VOCAB[tag], pos + 1
        # Length-prefixed types
        ln, pos = _varint_decode(buf, pos)
        payload = buf[pos:pos + ln]
        pos += ln
        if t == T_INT:
            zz, _ = _varint_decode(payload, 0)
            return _zigzag_decode(zz), pos
        if t == T_FLOAT:
            return struct.unpack("<d", payload)[0], pos
        if t == T_STR:
            return payload.decode("utf-8"), pos
        if t == T_LIST:
            count, p = _varint_decode(payload, 0)
            out = []
            for _ in range(count):
                v, p = self._decode_record(payload, p)
                out.append(v)
            return out, pos
        if t == T_DICT:
            count, p = _varint_decode(payload, 0)
            out = {}
            for _ in range(count):
                klen, p = _varint_decode(payload, p)
                kraw = payload[p:p + klen]
                p += klen
                if kraw[0] == INLINE_TAG:
                    kl, kp = _varint_decode(kraw, 1)
                    key = kraw[kp:kp + kl].decode("utf-8")
                else:
                    key = REVERSE_VOCAB[kraw[0]]
                v, p = self._decode_record(payload, p)
                out[key] = v
            return out, pos
        if t == T_CPP:
            return self._decode_cpp(payload), pos
        raise ValueError(f"Unknown type code: {t}")

    def _decode_cpp(self, payload):
        nparts, p = _varint_decode(payload, 0)
        blen, p = _varint_decode(payload, p)
        body = payload[p:p + blen].decode("utf-8")
        p += blen
        inc_map = {}
        for _ in range((nparts - 1) // 2):
            plen, p = _varint_decode(payload, p)
            path = payload[p:p + plen].decode("utf-8")
            p += plen
            clen, p = _varint_decode(payload, p)
            content = payload[p:p + clen].decode("utf-8")
            p += clen
            inc_map[path] = content
        if self.sidecar_dir is not None:
            os.makedirs(self.sidecar_dir, exist_ok=True)
            for path, content in inc_map.items():
                rel = path.lstrip("/\\")
                dst = os.path.normpath(os.path.join(self.sidecar_dir, rel))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "w", encoding="utf-8") as f:
                    f.write(content)
            if self.inline_includes:
                return _inline_block(body, inc_map)
            return body
        return _inline_block(body, inc_map)


# ============================================================
# Archive pack / unpack (gzip wrapper)
# ============================================================

def _read_inner_dict(buf):
    """Read the dictionary entries from an inner archive buffer."""
    if buf[:4] != MAGIC_RAW:
        raise ValueError(f"bad inner magic: {buf[:4]!r}")
    version = buf[4]
    if version != INNER_VERSION:
        raise ValueError(f"unsupported inner version: {version}")
    pos = 5
    n, pos = _varint_decode(buf, pos)
    entries = []
    for _ in range(n):
        ln, pos = _varint_decode(buf, pos)
        entries.append(buf[pos:pos + ln].decode("utf-8"))
        pos += ln
    return entries

def pack_yaml_bytes(yaml_path):
    """Return gzipped inner archive bytes."""
    with open(yaml_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    base_dir = os.path.dirname(os.path.abspath(yaml_path))

    # Pass 1: collect dictionary candidates
    collector = DictCollector()
    collector.walk(data)
    dict_entries = collector.build()

    # Pass 2: encode with dictionary
    enc = Encoder(dict_entries, base_dir)
    inner = enc.encode(data)

    # Pass 3: gzip
    gz = gzip.compress(inner, compresslevel=9)

    # Outer header: magic + version + uncompressed size (for diagnostics)
    header = MAGIC_GZ_PLAIN + bytes([1]) + struct.pack("<I", len(inner))
    return header + gz

def unpack_archive_bytes(buf, out_path, sidecar_dir=None, inline_includes=True):
    """Read a gzipped archive buffer and restore YAML to out_path."""
    if buf[:4] != MAGIC_GZ_PLAIN:
        raise ValueError(f"bad magic: {buf[:4]!r}")
    version = buf[4]
    if version != 1:
        raise ValueError(f"unsupported gz wrapper version: {version}")
    inner_size = struct.unpack("<I", buf[5:9])[0]
    gz = buf[9:]
    inner = gzip.decompress(gz)
    if len(inner) != inner_size:
        raise ValueError(f"inner size mismatch: expected {inner_size}, got {len(inner)}")

    dict_entries = _read_inner_dict(inner)
    dec = Decoder(dict_entries, sidecar_dir=sidecar_dir,
                  inline_includes=inline_includes)
    data = dec.decode(inner)
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(data, f, sort_keys=False, default_flow_style=False,
                       allow_unicode=True)


# ============================================================
# Bootstrap encryption (unchanged)
# ============================================================

class BootstrapCipher:
    def __init__(self, lib_path, prefix="gc",
                 password=b"", electronic=b"", seed=b""):
        self.prefix = prefix
        self.lib = ctypes.CDLL(lib_path)
        self._bind()
        abi = getattr(self.lib, f"{prefix}_abi_version")
        abi.restype = ctypes.c_int
        if abi() != 2:
            raise RuntimeError(f"bootstrap ABI mismatch: {abi()}")
        self.h = self._f("cipher_create", ctypes.c_void_p, [])()
        if not self.h:
            raise RuntimeError("cipher_create failed")
        if password:
            self._call_set("set_password", password)
        if electronic:
            self._call_set("set_electronic_password", electronic)
        if seed:
            self._call_set("set_seed", seed)

    def _bind(self):
        self._f = lambda name, restype, argtypes: self._make(
            f"{self.prefix}_{name}", restype, argtypes)

    def _make(self, full, restype, argtypes):
        fn = getattr(self.lib, full)
        fn.restype = restype
        fn.argtypes = argtypes
        return fn

    def _call_set(self, name, data):
        fn = self._f(name, ctypes.c_int,
                     [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t])
        buf = ctypes.create_string_buffer(data)
        rc = fn(self.h, buf, len(data))
        if rc != 0:
            raise RuntimeError(f"{name} failed rc={rc}: {self.last_error()}")

    def last_error(self):
        fn = self._f("last_error", ctypes.c_char_p, [])
        return (fn() or b"").decode("utf-8", "replace")

    def _crypt(self, name, data):
        fn = self._f(name, ctypes.c_int,
                     [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.POINTER(ctypes.c_size_t)])
        in_buf = ctypes.create_string_buffer(data)
        n = ctypes.c_size_t()
        fn(self.h, in_buf, len(data), None, 0, ctypes.byref(n))
        out_buf = ctypes.create_string_buffer(n.value)
        rc = fn(self.h, in_buf, len(data), out_buf, n.value, ctypes.byref(n))
        if rc != 0:
            raise RuntimeError(f"{name} failed rc={rc}: {self.last_error()}")
        return out_buf.raw[:n.value]

    def encrypt(self, data):
        return self._crypt("encrypt", data)

    def decrypt(self, data):
        return self._crypt("decrypt", data)

    def close(self):
        if getattr(self, "h", None):
            try:
                self._f("cipher_destroy", None, [ctypes.c_void_p])(self.h)
            except Exception:
                pass
            self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ============================================================
# Encrypted wrapper
# ============================================================

def _bootstrap_fingerprint(lib_path):
    with open(lib_path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def pack_encrypted(yaml_path, out_path, lib_path, prefix,
                   password, electronic, seed):
    gz_archive = pack_yaml_bytes(yaml_path)
    with BootstrapCipher(lib_path, prefix, password, electronic, seed) as bc:
        cipher = bc.encrypt(gz_archive)
    fp = _bootstrap_fingerprint(lib_path)
    header = bytearray()
    header += MAGIC_GZ_ENC
    header += bytes([ENC_VERSION])
    pref = prefix.encode("utf-8")
    header += bytes([len(pref)]) + pref
    fp_b = fp.encode("utf-8")
    header += bytes([len(fp_b)]) + fp_b
    header += struct.pack("<Q", len(cipher))
    with open(out_path, "wb") as f:
        f.write(bytes(header) + cipher)
    print(f"packed (encrypted): {yaml_path} ({os.path.getsize(yaml_path)} B) -> "
          f"{out_path} ({os.path.getsize(out_path)} B)")

def _read_enc_header(buf):
    if buf[:4] != MAGIC_GZ_ENC:
        raise ValueError(f"not a {MAGIC_GZ_ENC!r} file")
    pos = 4
    ver = buf[pos]; pos += 1
    if ver != ENC_VERSION:
        raise ValueError(f"unsupported enc version {ver}")
    plen = buf[pos]; pos += 1
    prefix = buf[pos:pos + plen].decode("utf-8"); pos += plen
    flen = buf[pos]; pos += 1
    fp = buf[pos:pos + flen].decode("utf-8"); pos += flen
    clen = struct.unpack("<Q", buf[pos:pos + 8])[0]; pos += 8
    cipher = buf[pos:pos + clen]
    if len(cipher) != clen:
        raise ValueError("truncated ciphertext")
    return prefix, fp, cipher

def unpack_encrypted(enc_path, out_yaml, lib_path,
                     password, electronic, seed,
                     sidecar_dir=None, inline_includes=True):
    with open(enc_path, "rb") as f:
        buf = f.read()
    prefix, stored_fp, cipher = _read_enc_header(buf)
    actual_fp = _bootstrap_fingerprint(lib_path)
    if actual_fp != stored_fp:
        raise RuntimeError(
            f"bootstrap fingerprint mismatch:\n"
            f"  archive: {stored_fp}\n"
            f"  local:   {actual_fp}\n"
            "Both nodes must use the same bootstrap component binary.")
    with BootstrapCipher(lib_path, prefix, password, electronic, seed) as bc:
        gz_archive = bc.decrypt(cipher)
    unpack_archive_bytes(gz_archive, out_yaml,
                         sidecar_dir=sidecar_dir,
                         inline_includes=inline_includes)
    print(f"unpacked (decrypted): {enc_path} -> {out_yaml}")


# ============================================================
# Run helper
# ============================================================

def run_gcgen(input_path, gcgen_path, extra_args,
              lib_path=None, password=b"", electronic=b"", seed=b"",
              sidecar_dir=None, inline_includes=True):
    tmp = tempfile.NamedTemporaryFile(suffix=".yaml", delete=False, mode="w")
    tmp_path = tmp.name; tmp.close()
    try:
        with open(input_path, "rb") as f:
            magic = f.read(4)
        if magic == MAGIC_GZ_ENC:
            if not lib_path:
                raise RuntimeError("encrypted input requires --bootstrap-lib")
            unpack_encrypted(input_path, tmp_path, lib_path,
                             password, electronic, seed,
                             sidecar_dir=sidecar_dir,
                             inline_includes=inline_includes)
        elif magic == MAGIC_GZ_PLAIN:
            with open(input_path, "rb") as f:
                unpack_archive_bytes(f.read(), tmp_path,
                                     sidecar_dir=sidecar_dir,
                                     inline_includes=inline_includes)
            print(f"unpacked: {input_path} -> {tmp_path}")
        else:
            with open(input_path, "rb") as f, open(tmp_path, "wb") as w:
                w.write(f.read())
        cmd = [sys.executable, gcgen_path, "--input", tmp_path] + extra_args
        print("running:", " ".join(cmd))
        return subprocess.call(cmd)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# ============================================================
# Info
# ============================================================

def info(input_path):
    with open(input_path, "rb") as f:
        buf = f.read()
    print(f"file: {input_path}  size: {len(buf)} B")
    if buf[:4] == MAGIC_GZ_PLAIN:
        version = buf[4]
        inner_size = struct.unpack("<I", buf[5:9])[0]
        print(f"type: gzipped plain archive  wrapper version: {version}")
        print(f"inner (uncompressed) size: {inner_size} B")
        print(f"compression ratio (outer/inner): {len(buf) / inner_size:.3f}")
        try:
            inner = gzip.decompress(buf[9:])
            entries = _read_inner_dict(inner)
            print(f"internal dictionary entries: {len(entries)}")
            if entries:
                preview = ", ".join(entries[:10])
                if len(entries) > 10:
                    preview += f", … (+{len(entries) - 10})"
                print(f"dictionary preview: {preview}")
        except Exception as e:
            print(f"decompress failed: {e}")
    elif buf[:4] == MAGIC_GZ_ENC:
        prefix, fp, cipher = _read_enc_header(buf)
        print(f"type: gzipped encrypted archive  prefix: {prefix}")
        print(f"bootstrap fingerprint: {fp[:16]}...")
        print(f"ciphertext size: {len(cipher)} B")
    elif buf[:4] == MAGIC_RAW:
        print(f"type: raw inner archive (uncompressed, no gzip wrapper)")
    else:
        print(f"unknown type: {buf[:4]!r}")


# ============================================================
# CLI
# ============================================================

def _creds_from_args(a):
    pw = a.password.encode() if a.password else b""
    el = a.electronic.encode() if a.electronic else b""
    sd = a.seed.encode() if a.seed else b""
    return pw, el, sd

def main():
    ap = argparse.ArgumentParser(description="gcgen YAML <-> .gcdef[.enc] (v2)")
    ap.add_argument("--vocab", default=DEFAULT_VOCAB_FILE)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack")
    p_pack.add_argument("input")
    p_pack.add_argument("-o", "--output", required=True)
    p_pack.add_argument("--encrypt", action="store_true")
    p_pack.add_argument("--bootstrap-lib", default=None)
    p_pack.add_argument("--prefix", default="gc")
    p_pack.add_argument("--password", default=None)
    p_pack.add_argument("--electronic", default=None)
    p_pack.add_argument("--seed", default=None)

    p_unpack = sub.add_parser("unpack")
    p_unpack.add_argument("input")
    p_unpack.add_argument("-o", "--output", required=True)
    p_unpack.add_argument("--sidecar", default=None)
    p_unpack.add_argument("--no-inline", action="store_true")
    p_unpack.add_argument("--bootstrap-lib", default=None)
    p_unpack.add_argument("--password", default=None)
    p_unpack.add_argument("--electronic", default=None)
    p_unpack.add_argument("--seed", default=None)

    p_run = sub.add_parser("run")
    p_run.add_argument("input")
    p_run.add_argument("--gcgen", required=True)
    p_run.add_argument("--include", default=".")
    p_run.add_argument("--build", action="store_true")
    p_run.add_argument("--run-tests", action="store_true")
    p_run.add_argument("--lint", action="store_true")
    p_run.add_argument("--log", default=None)
    p_run.add_argument("--platform", default=None)
    p_run.add_argument("--arch", default=None)
    p_run.add_argument("--bootstrap-lib", default=None)
    p_run.add_argument("--password", default=None)
    p_run.add_argument("--electronic", default=None)
    p_run.add_argument("--seed", default=None)
    p_run.add_argument("--sidecar", default=None)
    p_run.add_argument("--no-inline", action="store_true")

    p_info = sub.add_parser("info")
    p_info.add_argument("input")

    args = ap.parse_args()
    load_vocab(args.vocab)

    if args.cmd == "pack":
        if args.encrypt:
            if not args.bootstrap_lib:
                print("--encrypt requires --bootstrap-lib", file=sys.stderr)
                sys.exit(2)
            pw, el, sd = _creds_from_args(args)
            pack_encrypted(args.input, args.output,
                           args.bootstrap_lib, args.prefix,
                           pw, el, sd)
        else:
            data = pack_yaml_bytes(args.input)
            with open(args.output, "wb") as f:
                f.write(data)
            orig = os.path.getsize(args.input)
            print(f"packed: {args.input} ({orig} B) -> "
                  f"{args.output} ({len(data)} B)")

    elif args.cmd == "unpack":
        with open(args.input, "rb") as f:
            magic = f.read(4)
        if magic == MAGIC_GZ_ENC:
            if not args.bootstrap_lib:
                print("encrypted input requires --bootstrap-lib", file=sys.stderr)
                sys.exit(2)
            pw, el, sd = _creds_from_args(args)
            unpack_encrypted(args.input, args.output,
                             args.bootstrap_lib, pw, el, sd,
                             sidecar_dir=args.sidecar,
                             inline_includes=not args.no_inline)
        else:
            if args.no_inline and not args.sidecar:
                print("--no-inline requires --sidecar", file=sys.stderr)
                sys.exit(2)
            with open(args.input, "rb") as f:
                unpack_archive_bytes(f.read(), args.output,
                                     sidecar_dir=args.sidecar,
                                     inline_includes=not args.no_inline)
            print(f"unpacked: {args.input} -> {args.output}")

    elif args.cmd == "info":
        info(args.input)

    elif args.cmd == "run":
        extra = ["--include", args.include]
        if args.build:
            extra.append("--build")
        if args.run_tests:
            extra.append("--run-tests")
        if args.lint:
            extra.append("--lint")
        if args.log:
            extra += ["--log", args.log]
        if args.platform:
            extra += ["--platform", args.platform]
        if args.arch:
            extra += ["--arch", args.arch]
        pw, el, sd = _creds_from_args(args)
        rc = run_gcgen(args.input, args.gcgen, extra,
                       lib_path=args.bootstrap_lib,
                       password=pw, electronic=el, seed=sd,
                       sidecar_dir=args.sidecar,
                       inline_includes=not args.no_inline)
        sys.exit(rc)


if __name__ == "__main__":
    main()
