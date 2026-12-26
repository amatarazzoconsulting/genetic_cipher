#!/usr/bin/env python3
"""
gcdef_pack.py — compact, encrypt, and run gcgen YAML definitions as .gcdef

Workflow:
  (one-time)  build the bootstrap component with gcgen
  (both nodes) keep the same bootstrap library + credentials

  pack   cipher.yaml            -> cipher.gcdef         (compressed only)
  pack   cipher.yaml --encrypt  -> cipher.gcdef.enc     (compressed + encrypted)
  unpack cipher.gcdef           -> restored.yaml
  unpack cipher.gcdef.enc       -> restored.yaml        (needs bootstrap)
  run    cipher.gcdef[.enc]     -> restore YAML + invoke gcgen

Encryption is delegated to a gcgen-built component (the "bootstrap"): its
C ABI encrypt/decrypt is called via ctypes. The compressed archive is encrypted
as a single opaque blob; the header inside the .gcdef.enc format records
the bootstrap component name and ABI version so mismatched nodes fail fast.
"""

import sys
import os
import re
import json
import struct
import ctypes
import subprocess
import tempfile
import argparse
import hashlib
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

MAGIC_PLAIN = b"GCD2"     # compressed archive
MAGIC_ENC   = b"GCE1"     # encrypted wrapper (compressed inside)
ENC_VERSION = 1

T_NULL  = 0
T_BOOL  = 1
T_INT   = 2
T_FLOAT = 3
T_STR   = 4
T_LIST  = 5
T_DICT  = 6
T_VOCAB = 7
T_CPP   = 8

INLINE_TAG = 255

CPP_BLOCK_KEYS     = {"cpp"}
CPP_LINE_LIST_KEYS = {"declares"}
_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.MULTILINE)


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
# Varint / zigzag
# ============================================================

def _varint_encode(n):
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
# C++ include extraction / inlining
# ============================================================

def _extract_includes(text, base_dir):
    mapping = {}
    missing = []
    for m in _INCLUDE_RE.finditer(text):
        delim, path = m.group(1), m.group(2)
        cand = os.path.normpath(os.path.join(base_dir, path))
        if os.path.isfile(cand):
            try:
                with open(cand, "r", encoding="utf-8") as f:
                    mapping[path] = f.read()
            except (UnicodeDecodeError, OSError):
                missing.append(path)
        elif delim == '"':
            missing.append(path)
    return mapping, missing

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
# Encoder
# ============================================================

def _encode_value(val, key=None, base_dir=None):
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
        if key in CPP_LINE_LIST_KEYS and base_dir is not None:
            text = "\n".join(val)
            inc_map, _ = _extract_includes(text, base_dir)
            return T_CPP, _encode_cpp_payload(text, inc_map)
        parts = [_encode_record(item, base_dir=base_dir) for item in val]
        return T_LIST, _varint_encode(len(val)) + b"".join(parts)
    if isinstance(val, dict):
        parts = []
        for k, v in val.items():
            if isinstance(k, str) and k in VOCAB:
                key_bytes = bytes([VOCAB[k]])
            else:
                raw_k = str(k).encode("utf-8")
                key_bytes = bytes([INLINE_TAG]) + _varint_encode(len(raw_k)) + raw_k
            val_bytes = _encode_record(v, key=k, base_dir=base_dir)
            parts.append(_varint_encode(len(key_bytes)) + key_bytes + val_bytes)
        return T_DICT, _varint_encode(len(val)) + b"".join(parts)
    raise TypeError(f"Unsupported type: {type(val)}")

def _encode_record(val, key=None, base_dir=None):
    if isinstance(val, str) and key in CPP_BLOCK_KEYS and base_dir is not None:
        inc_map, _ = _extract_includes(val, base_dir)
        if inc_map:
            payload = _encode_cpp_payload(val, inc_map)
            return bytes([T_CPP]) + _varint_encode(len(payload)) + payload
    t, payload = _encode_value(val, key=key, base_dir=base_dir)
    if t == T_VOCAB:
        return bytes([t]) + payload
    return bytes([t]) + _varint_encode(len(payload)) + payload


# ============================================================
# Decoder
# ============================================================

def _decode_payload(type_code, payload, sidecar_dir=None, inline_includes=True):
    if type_code == T_NULL:
        return None
    if type_code == T_BOOL:
        return payload[0] != 0
    if type_code == T_VOCAB:
        tag = payload[0]
        if tag == INLINE_TAG:
            ln, p = _varint_decode(payload, 1)
            return payload[p:p + ln].decode("utf-8")
        return REVERSE_VOCAB[tag]
    if type_code == T_INT:
        zz, _ = _varint_decode(payload, 0)
        return _zigzag_decode(zz)
    if type_code == T_FLOAT:
        return struct.unpack("<d", payload)[0]
    if type_code == T_STR:
        return payload.decode("utf-8")
    if type_code == T_LIST:
        count, p = _varint_decode(payload, 0)
        out = []
        for _ in range(count):
            v, p = _decode_record_from(payload, p,
                                       sidecar_dir=sidecar_dir,
                                       inline_includes=inline_includes)
            out.append(v)
        return out
    if type_code == T_DICT:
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
            v, p = _decode_record_from(payload, p,
                                       sidecar_dir=sidecar_dir,
                                       inline_includes=inline_includes)
            out[key] = v
        return out
    if type_code == T_CPP:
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
        if sidecar_dir is not None:
            os.makedirs(sidecar_dir, exist_ok=True)
            for path, content in inc_map.items():
                rel = path.lstrip("/\\")
                dst = os.path.normpath(os.path.join(sidecar_dir, rel))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "w", encoding="utf-8") as f:
                    f.write(content)
            if inline_includes:
                return _inline_block(body, inc_map)
            return body
        return _inline_block(body, inc_map)
    raise ValueError(f"Unknown type code: {type_code}")

def _decode_record_from(buf, pos, sidecar_dir=None, inline_includes=True):
    type_code = buf[pos]
    pos += 1
    if type_code in (T_NULL, T_BOOL, T_VOCAB):
        if type_code == T_VOCAB:
            tag = buf[pos]
            if tag == INLINE_TAG:
                ln, p = _varint_decode(buf, pos + 1)
                return buf[p:p + ln].decode("utf-8"), p + ln
            return REVERSE_VOCAB[tag], pos + 1
        return _decode_payload(type_code, buf[pos:pos + 1],
                               sidecar_dir=sidecar_dir,
                               inline_includes=inline_includes), pos + 1
    ln, pos = _varint_decode(buf, pos)
    payload = buf[pos:pos + ln]
    pos += ln
    return _decode_payload(type_code, payload,
                           sidecar_dir=sidecar_dir,
                           inline_includes=inline_includes), pos


# ============================================================
# Plain archive pack / unpack
# ============================================================

def pack_yaml_bytes(yaml_path):
    with open(yaml_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    base_dir = os.path.dirname(os.path.abspath(yaml_path))
    body = bytearray()
    body += MAGIC_PLAIN
    body += bytes([2])  # version
    body += struct.pack("<H", len(data))
    for k, v in data.items():
        if k in VOCAB:
            key_bytes = bytes([VOCAB[k]])
        else:
            raw = str(k).encode("utf-8")
            key_bytes = bytes([INLINE_TAG]) + _varint_encode(len(raw)) + raw
        body += _varint_encode(len(key_bytes)) + key_bytes
        body += _encode_record(v, key=k, base_dir=base_dir)
    return bytes(body)

def unpack_archive_bytes(buf, out_path,
                         sidecar_dir=None, inline_includes=True):
    if buf[:4] != MAGIC_PLAIN:
        raise ValueError(f"bad magic: {buf[:4]!r}")
    version = buf[4]
    if version != 2:
        raise ValueError(f"unsupported archive version: {version}")
    count = struct.unpack("<H", buf[5:7])[0]
    pos = 7
    data = {}
    for _ in range(count):
        klen, pos = _varint_decode(buf, pos)
        kraw = buf[pos:pos + klen]
        pos += klen
        if kraw[0] == INLINE_TAG:
            kl, kp = _varint_decode(kraw, 1)
            key = kraw[kp:kp + kl].decode("utf-8")
        else:
            key = REVERSE_VOCAB[kraw[0]]
        val, pos = _decode_record_from(buf, pos,
                                       sidecar_dir=sidecar_dir,
                                       inline_includes=inline_includes)
        data[key] = val
    if pos != len(buf):
        raise ValueError(f"trailing bytes: {len(buf) - pos}")
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(data, f, sort_keys=False, default_flow_style=False,
                       allow_unicode=True)


# ============================================================
# Bootstrap encryption component (ctypes)
# ============================================================

class BootstrapCipher:
    """Wraps a gcgen-built component's C ABI for encrypt/decrypt.

    The library must export the standard v2 surface:
      <prefix>_cipher_create
      <prefix>_cipher_destroy
      <prefix>_set_password
      <prefix>_set_electronic_password
      <prefix>_set_seed
      <prefix>_encrypt
      <prefix>_decrypt
      <prefix>_last_error
      <prefix>_abi_version
      <prefix>_component_name
    """

    def __init__(self, lib_path, prefix="gc",
                 password=b"", electronic=b"", seed=b""):
        self.prefix = prefix
        self.lib = ctypes.CDLL(lib_path)
        self._bind()
        abi = self.lib.__getattr__(f"{prefix}_abi_version")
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
                      ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)])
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
# Encrypted wrapper format
# ============================================================

def _bootstrap_fingerprint(lib_path):
    with open(lib_path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def pack_encrypted(yaml_path, out_path, lib_path, prefix,
                   password, electronic, seed):
    """Compressed archive + bootstrap encrypt -> .gcdef.enc"""
    plain = pack_yaml_bytes(yaml_path)
    with BootstrapCipher(lib_path, prefix, password, electronic, seed) as bc:
        cipher = bc.encrypt(plain)
    fp = _bootstrap_fingerprint(lib_path)
    header = bytearray()
    header += MAGIC_ENC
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
    if buf[:4] != MAGIC_ENC:
        raise ValueError(f"not a {MAGIC_ENC!r} file")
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

def unpack_encrypted(enc_path, out_yaml,
                     lib_path, password, electronic, seed,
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
        plain = bc.decrypt(cipher)
    unpack_archive_bytes(plain, out_yaml,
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
        if magic == MAGIC_ENC:
            if not lib_path:
                raise RuntimeError("encrypted input requires --bootstrap-lib")
            unpack_encrypted(input_path, tmp_path, lib_path,
                             password, electronic, seed,
                             sidecar_dir=sidecar_dir,
                             inline_includes=inline_includes)
        elif magic == MAGIC_PLAIN:
            with open(input_path, "rb") as f:
                unpack_archive_bytes(f.read(), tmp_path,
                                     sidecar_dir=sidecar_dir,
                                     inline_includes=inline_includes)
            print(f"unpacked: {input_path} -> {tmp_path}")
        else:
            # assume YAML; copy as-is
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
# CLI
# ============================================================

def _creds_from_args(a):
    pw = a.password.encode() if a.password else b""
    el = a.electronic.encode() if a.electronic else b""
    sd = a.seed.encode() if a.seed else b""
    return pw, el, sd

def main():
    ap = argparse.ArgumentParser(description="gcgen YAML <-> .gcdef[.enc]")
    ap.add_argument("--vocab", default=DEFAULT_VOCAB_FILE)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack")
    p_pack.add_argument("input")
    p_pack.add_argument("-o", "--output", required=True)
    p_pack.add_argument("--encrypt", action="store_true",
                        help="encrypt using a bootstrap component")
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
            print(f"packed: {args.input} ({os.path.getsize(args.input)} B) -> "
                  f"{args.output} ({len(data)} B)")

    elif args.cmd == "unpack":
        with open(args.input, "rb") as f:
            magic = f.read(4)
        if magic == MAGIC_ENC:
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
        with open(args.input, "rb") as f:
            buf = f.read()
        print(f"file: {args.input}  size: {len(buf)} B")
        if buf[:4] == MAGIC_PLAIN:
            print(f"type: plain archive  version: {buf[4]}")
        elif buf[:4] == MAGIC_ENC:
            prefix, fp, cipher = _read_enc_header(buf)
            print(f"type: encrypted archive  prefix: {prefix}")
            print(f"bootstrap fingerprint: {fp[:16]}...")
            print(f"ciphertext size: {len(cipher)} B")
        else:
            print(f"unknown type: {buf[:4]!r}")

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
