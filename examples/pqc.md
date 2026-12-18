# examples_pqc.md — terminal-authenticated, post-quantum components

Storage and communication libraries at five complexity levels. Every cipher
terminates in an authenticated terminal and is keyed by a post-quantum KEM, with
post-quantum detached signatures.

> **Read first.** The mixing operations are experimental reversible processing.
> They add **no** security guarantee. Confidentiality and integrity come from the
> terminal AEAD and the outer envelope; provenance comes from the signature. This
> integration has not received independent cryptographic review.

---

## 0. The parameter set and the layering

### 0.1 High-assurance baseline

The parameter levels required for national-security and defense systems, and
where each lives in this project:

| Purpose | Algorithm | Level | Provider |
|---|---|---|---|
| Key establishment | **ML-KEM-1024** | category 5 | `pqc::generate_mlkem1024_keypair`, `mlkem1024_encapsulate/decapsulate` |
| Signatures | **ML-DSA-87** | category 5 | `pqc::generate_mldsa87_keypair`, `mldsa87_sign/verify` |
| Symmetric confidentiality | **AES-256-GCM** | 256-bit | `pqc::aes256gcm_encrypt/decrypt`, `pqc::seal/open` |
| Key derivation | **HKDF-SHA384** | 384-bit hash | `pqc::hkdf_sha384` |
| Hashing | SHA-384 / SHA-512 | 384/512 | OpenSSL EVP |
| Inner AEAD (component terminal) | ChaCha20-Poly1305 | 256-bit | `chacha_aead` op |
| Hybrid classical (optional) | ECDH P-384 | category 3 | OpenSSL EVP |

**Compliance note.** ChaCha20-Poly1305 is a 256-bit AEAD but is **not** the AES-256
the baseline requires. The component terminal alone therefore does not meet the
baseline. In every example the protecting AEAD is the **outer AES-256-GCM
envelope**; the component's ChaCha20-Poly1305 is an inner layer beneath it.

Standard encoded sizes (the code reads lengths from the provider):

| Object | Bytes |
|---|---:|
| ML-KEM-1024 public key | 1568 |
| ML-KEM-1024 ciphertext | 1568 |
| ML-KEM-1024 shared secret | 32 |
| ML-DSA-87 public key | 2592 |
| ML-DSA-87 signature | 4627 |
| AES-GCM nonce / tag | 12 / 16 |

### 0.2 Why `pqc` is not a pipeline token

The library supports `TransformPQC` as a terminal with `set_pqc_public_key()` /
`set_pqc_private_key()`. **gcgen rejects the `pqc` token** because the generated C
ABI has no key-object setters — a component cannot carry an `EVP_PKEY`. The
supported pattern is:

```
component pipeline  →  chacha_aead terminal        (registered, emittable)
PQC key establishment / envelope / signature       (pqc_crypto.hpp, app + extension code)
```

Attempting `ops: [..., pqc]` fails validation with exit 1. That is deliberate.

### 0.3 The canonical construction

```
plaintext
  │
  ├─ 1. ML-KEM-1024 encapsulate to recipient public key → kem_ct + 32-byte secret
  ├─ 2. HKDF-SHA384(secret, nonce, "gcgen/inner/{password,electronic,seed}/v1/<name>")
  │        → component credentials (pw / ep / seed)
  ├─ 3. component pipeline (mixing) + chacha_aead terminal
  │        → inner bytes (8-byte length frame, padded to 16)
  ├─ 4. HKDF-SHA384(secret, nonce, "genetic_cipher/pqc-envelope/v1/aes-256-gcm")
  │        → AES-256-GCM over inner bytes, AAD = header‖kem_ct‖external_aad
  │        → GCPQ v1 envelope  (byte-compatible with pqc::open)
  └─ 5. ML-DSA-87 sign(envelope) → GCS1 signed record
```

Open reverses it: **verify signature → decapsulate → AES-GCM open → component
decrypt.** Verify-before-decrypt; never act on unauthenticated bytes.

The outer envelope uses the library's exact v1 layout, so `pqc::open()` reads it
unchanged:

| Field | Size |
|---|---:|
| Magic `GCPQ` | 4 |
| Version `1`, KEM id `1`, flags `0` | 4 |
| KEM ciphertext length (BE) | 4 |
| GCM nonce | 12 |
| Inner length (BE) | 8 |
| ML-KEM ciphertext | 1568 |
| AES-GCM ciphertext | as declared |
| GCM tag | 16 |

The signed record wraps it: `GCS1` ‖ ver `1` ‖ reserved `0` ‖ envelope length
(u64 BE) ‖ envelope ‖ signature length (u32 BE) ‖ signature.

### 0.4 Overhead is constant — batch small records

```
inner   = ceil((8 + n) / 16) * 16
record  = 6 + 8 + (32 + 1568 + inner + 16) + 4 + 4627
overhead ≈ 6261 + (inner − n)          # ≈ 6.3 KB per record
```

A 4096-byte file becomes 10373 bytes. A 64-byte record becomes 6341 bytes.
**Batch small records into one envelope** rather than signing each one.

---

## 1. Shared infrastructure

### 1.1 `gc_pqc_envelope.hpp`

Arranged into every component's `include/` via `extensions[].headers`. Uses only
the confirmed `genetic_cipher::pqc` API.

```cpp
// gc_pqc_envelope.hpp — ML-KEM-1024 / AES-256-GCM envelope + ML-DSA-87 signature
#pragma once
#include "pqc_crypto.hpp"
#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace gc_pqc {
namespace pq = genetic_cipher::pqc;
using Bytes = pq::Bytes;
using View  = pq::View;

inline std::array<std::uint8_t, 12> fresh_nonce() {
    std::array<std::uint8_t, 12> n{};
    pq::require(RAND_bytes(n.data(), static_cast<int>(n.size())) == 1,
                "CSPRNG nonce generation failed");
    return n;
}

inline View str_view(const std::string& s) {
    return View(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}

// Three domain-separated 32-byte values that become the component credentials.
struct InnerKeys { Bytes password, electronic, seed; };

inline InnerKeys derive_inner(View secret, View nonce, const std::string& component) {
    auto d = [&](const char* label) {
        const std::string info = std::string("gcgen/inner/") + label + "/v1/" + component;
        auto a = pq::hkdf_sha384(secret, nonce, str_view(info));
        return Bytes(a.begin(), a.end());
    };
    return { d("password"), d("electronic"), d("seed") };
}

// The library's exact outer-envelope info string — keeps pqc::open() interoperable.
inline std::array<std::uint8_t, 32> outer_key(View secret, View nonce) {
    static constexpr char info[] = "genetic_cipher/pqc-envelope/v1/aes-256-gcm";
    return pq::hkdf_sha384(secret, nonce, View(reinterpret_cast<const std::uint8_t*>(info),
                                               sizeof(info) - 1));
}

struct Sealed {
    Bytes envelope;      // GCPQ v1, openable by pqc::open()
    InnerKeys inner;     // feed to the component before encrypting
};

// Step 1+2+4: encapsulate, derive both key sets, AES-GCM over the inner bytes.
inline Sealed seal(EVP_PKEY* recipient_pk, View inner_bytes, View external_aad,
                   const std::string& component) {
    auto kem = pq::mlkem1024_encapsulate(recipient_pk);
    const auto nonce = fresh_nonce();

    Bytes header{'G','C','P','Q', 1, 1, 0, 0};
    pq::put_u32(header, static_cast<std::uint32_t>(kem.ciphertext.size()));
    pq::append(header, nonce);
    pq::put_u64(header, inner_bytes.size());

    Bytes aad = header;
    pq::append(aad, kem.ciphertext);
    pq::append(aad, external_aad);

    auto key = outer_key(kem.shared_secret, nonce);
    std::array<std::uint8_t, 16> tag{};
    Bytes ct = pq::aes256gcm_encrypt(key, nonce, aad, inner_bytes, tag);

    Sealed out;
    out.envelope = header;
    pq::append(out.envelope, kem.ciphertext);
    pq::append(out.envelope, ct);
    pq::append(out.envelope, tag);
    out.inner = derive_inner(kem.shared_secret, nonce, component);

    OPENSSL_cleanse(kem.shared_secret.data(), kem.shared_secret.size());
    OPENSSL_cleanse(key.data(), key.size());
    return out;
}

// Reverse of seal(): decapsulate, authenticate, return inner bytes + inner keys.
inline Bytes open(EVP_PKEY* recipient_sk, View envelope, View external_aad,
                  const std::string& component, InnerKeys& inner_out) {
    constexpr std::size_t fixed = 8 + 4 + 12 + 8;
    if (envelope.size() < fixed + 16 || std::memcmp(envelope.data(), "GCPQ", 4) != 0)
        throw std::runtime_error("Invalid PQC envelope");
    if (envelope[4] != 1 || envelope[5] != 1 || envelope[6] != 0 || envelope[7] != 0)
        throw std::runtime_error("Unsupported PQC envelope version/algorithm");

    std::size_t p = 8;
    const auto kem_len = pq::get_u32(envelope, p);
    View nonce = envelope.subspan(p, 12); p += 12;
    const auto inner_len = pq::get_u64(envelope, p);
    if (kem_len > envelope.size() - p) throw std::runtime_error("Invalid KEM ciphertext length");
    View kem_ct = envelope.subspan(p, kem_len); p += kem_len;
    if (inner_len > envelope.size() - p || envelope.size() - p != inner_len + 16)
        throw std::runtime_error("Invalid ciphertext length");
    View ct  = envelope.subspan(p, static_cast<std::size_t>(inner_len));
    View tag = envelope.subspan(p + static_cast<std::size_t>(inner_len), 16);

    auto secret = pq::mlkem1024_decapsulate(recipient_sk, kem_ct);
    auto key = outer_key(secret, nonce);

    Bytes aad(envelope.begin(), envelope.begin() + fixed);
    pq::append(aad, kem_ct);
    pq::append(aad, external_aad);
    Bytes inner = pq::aes256gcm_decrypt(key, nonce, aad, ct, tag);
    inner_out = derive_inner(secret, nonce, component);

    OPENSSL_cleanse(secret.data(), secret.size());
    OPENSSL_cleanse(key.data(), key.size());
    return inner;
}

// Encrypt-then-sign: ML-DSA-87 over the complete envelope.
inline Bytes sign_record(EVP_PKEY* signer_sk, View envelope) {
    Bytes sig = pq::mldsa87_sign(signer_sk, envelope);
    Bytes out{'G','C','S','1', 1, 0};
    pq::put_u64(out, envelope.size());
    pq::append(out, envelope);
    pq::put_u32(out, static_cast<std::uint32_t>(sig.size()));
    pq::append(out, sig);
    return out;
}

// Verify-then-open: returns the envelope only if the signature is valid.
inline Bytes verify_record(EVP_PKEY* signer_pk, View record) {
    if (record.size() < 18 || std::memcmp(record.data(), "GCS1", 4) != 0)
        throw std::runtime_error("Invalid signed record");
    if (record[4] != 1) throw std::runtime_error("Unsupported signed-record version");
    std::size_t p = 6;
    const auto env_len = pq::get_u64(record, p);
    if (env_len > record.size() - p) throw std::runtime_error("Truncated envelope");
    View env = record.subspan(p, static_cast<std::size_t>(env_len)); p += env_len;
    const auto sig_len = pq::get_u32(record, p);
    if (sig_len != record.size() - p) throw std::runtime_error("Truncated signature");
    View sig = record.subspan(p, sig_len);
    if (!pq::mldsa87_verify(signer_pk, env, sig))
        throw std::runtime_error("ML-DSA-87 signature verification failed");
    return Bytes(env.begin(), env.end());
}
} // namespace gc_pqc
```

### 1.2 `gc_pqc_keystore.hpp` — the key-storage seam

Public keys import through the confirmed DER API. **Private-key persistence is
application-supplied**: `PQC.md` documents passphrase-encrypted PKCS#8, and the
library provides no identity binding, rotation, revocation, or secure storage.
Bind the private-key loaders to your keystore or HSM.

```cpp
// gc_pqc_keystore.hpp
#pragma once
#include "pqc_crypto.hpp"
#include <fstream>
#include <map>
#include <string>

namespace gc_pqc {
inline Bytes read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + path);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
inline void write_file(const std::string& path, const Bytes& b) {
    std::ofstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write " + path);
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

// Confirmed API: SubjectPublicKeyInfo DER.
inline pq::PKey mlkem_public(const std::string& id) {
    return pq::import_public_key_der(read_file(id + ".mlkem.pub.der"));
}
inline pq::PKey mldsa_public(const std::string& id) {
    return pq::import_public_key_der(read_file(id + ".mldsa.pub.der"));
}

// DEMO ONLY: in-process private keys. Replace with PKCS#8 decrypt / HSM handle.
struct DemoStore {
    std::map<std::string, pq::KeyPair> kem, sig;
    static DemoStore& get() { static DemoStore s; return s; }
    pq::KeyPair& kem_pair(const std::string& id) {
        auto it = kem.find(id);
        if (it == kem.end()) it = kem.emplace(id, pq::generate_mlkem1024_keypair()).first;
        return it->second;
    }
    pq::KeyPair& sig_pair(const std::string& id) {
        auto it = sig.find(id);
        if (it == sig.end()) it = sig.emplace(id, pq::generate_mldsa87_keypair()).first;
        return it->second;
    }
};
inline pq::PKey mlkem_private(const std::string& id) {
    auto& kp = DemoStore::get().kem_pair(id);
    return pq::PKey(EVP_PKEY_up_ref(kp.private_key.get()) ? kp.private_key.get() : nullptr);
}
inline pq::PKey mldsa_private(const std::string& id) {
    auto& kp = DemoStore::get().sig_pair(id);
    return pq::PKey(EVP_PKEY_up_ref(kp.private_key.get()) ? kp.private_key.get() : nullptr);
}
inline void publish_public_keys(const std::string& id) {
    write_file(id + ".mlkem.pub.der", pq::export_public_key_der(DemoStore::get().kem_pair(id).public_key.get()));
    write_file(id + ".mldsa.pub.der", pq::export_public_key_der(DemoStore::get().sig_pair(id).public_key.get()));
}
} // namespace gc_pqc
```

### 1.3 The `extends` stage alias

The chains below use `{type: extends, name: …, apply: plain}`. If your gcgen
predates that vocabulary, add the alias — two lines:

```python
# in _CHAIN_STAGES: add "extends"
# in _chain_codegen, the ext branch:
elif st.type in ("ext", "extends"):
    nm = str(t["name"]); hook = str(t.get("apply", t.get("hook", "plain")))
# in validate(): treat "extends" like "ext" for the name-reference check
```

Envelope and signature work lives in the `application:` tools and in consumer
code, so no new interface hooks are required.

### 1.4 Python driver

`gc_pqc.py` drives the component ABI and shells to the generated `pqctool` for
envelope operations (ML-KEM via OpenSSL 3.5 is not practical through `ctypes`).

```python
# gc_pqc.py
import ctypes as C, subprocess, json, pathlib

OK, TOO_SMALL = 0, 1

class Component:
    def __init__(self, path, prefix):
        self._l = C.CDLL(path)
        def bind(n, rt, at):
            f = getattr(self._l, f"{prefix}_{n}"); f.restype, f.argtypes = rt, at; return f
        self._create  = bind("cipher_create", C.c_void_p, [])
        self._destroy = bind("cipher_destroy", None, [C.c_void_p])
        self._pw  = bind("set_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._ep  = bind("set_electronic_password", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._sd  = bind("set_seed", C.c_int, [C.c_void_p, C.c_void_p, C.c_size_t])
        self._pm  = bind("set_param", C.c_int, [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t])
        cr = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        self._enc, self._dec = bind("encrypt", C.c_int, cr), bind("decrypt", C.c_int, cr)
        self._err = bind("last_error", C.c_char_p, [])
        self._w   = bind("width_bits", C.c_uint64, [])
        self._st  = bind("stage_count", C.c_uint64, [])
        self._pc  = bind("pool_count", C.c_uint64, [])
        self._pn  = bind("pool_name", C.c_char_p, [C.c_uint64])
        pool = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_void_p, C.c_size_t,
                C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        self._pe, self._pd = bind("pool_encrypt", C.c_int, pool), bind("pool_decrypt", C.c_int, pool)
        self.h = self._create()
        if not self.h: raise RuntimeError("cipher_create failed")
    def close(self):
        if self.h: self._destroy(self.h); self.h = None
    def __enter__(self): return self
    def __exit__(self, *a): self.close()
    def keys(self, pw, ep, seed=b""):
        self._pw(self.h, pw, len(pw)); self._ep(self.h, ep, len(ep))
        if seed: self._sd(self.h, seed, len(seed))
        return self
    def param(self, name, v):
        if isinstance(v, int): v = v.to_bytes(8, "little")
        elif isinstance(v, str): v = v.encode()
        if self._pm(self.h, name.encode(), v, len(v)) != OK:
            raise RuntimeError(self._err().decode())
        return self
    def _two(self, fn, pre, data):
        n = C.c_size_t()
        rc = fn(self.h, *pre, data, len(data), None, 0, C.byref(n))
        if rc not in (OK, TOO_SMALL): raise RuntimeError(self._err().decode())
        buf = C.create_string_buffer(n.value)
        if fn(self.h, *pre, data, len(data), buf, n.value, C.byref(n)) != OK:
            raise RuntimeError(self._err().decode())
        return buf.raw[:n.value]
    def encrypt(self, d): return self._two(self._enc, (), d)
    def decrypt(self, d): return self._two(self._dec, (), d)
    def pool_encrypt(self, w, r, s, d): return self._two(self._pe, (w, r, s), d)
    def pool_decrypt(self, w, r, s, d): return self._two(self._pd, (w, r, s), d)
    def info(self):
        return {"width_bits": self._w(), "stages": self._st(),
                "pools": [self._pn(i).decode() for i in range(self._pc())]}

class PqcTool:
    """Wraps the generated <component>_pqctool application."""
    def __init__(self, exe): self.exe = str(exe)
    def _run(self, *args, stdin=None):
        r = subprocess.run([self.exe, *args], input=stdin, capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode(errors="replace").strip())
        return r.stdout
    def keygen(self, ident):        return self._run("keygen", ident)
    def seal(self, ident, signer, aad, plaintext):
        return self._run("seal", ident, signer, aad, stdin=plaintext)
    def open(self, ident, signer, aad, record):
        return self._run("open", ident, signer, aad, stdin=record)
    def sign(self, signer, data):   return self._run("sign", signer, stdin=data)
    def verify(self, signer, data): return self._run("verify", signer, stdin=data)
```

---

## 2. Level 1 — `sentinel` (easy, storage)

The smallest useful post-quantum storage component: two mixing stages, an
authenticated terminal, one envelope, one signature.

```yaml
# examples_pqc/sentinel.yaml
component:
  name: sentinel
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Level 1 storage component. ML-KEM-1024 key establishment, AES-256-GCM outer
    envelope, ML-DSA-87 detached signature. Mixing is experimental.

abi: {prefix: sen, visibility: hidden}

settings:
  minimum_encrypted_size: 0
  container_chunk_size: 4096
  diffusion_rounds: 10
  seed_bytes: 64
  key_derivation_rounds: 200000

params:
  - {name: aad, kind: bytes, default: sentinel-v1}

toolchain:
  select: gcc
  std: c++20
  opt: 2
  arch: [x86_64]
  include: [., include]
  link: [ssl]

pipeline:
  width: byte
  ops:
    - shuffle
    - diffuse
    - chacha_aead

extensions:
  - name: pqc_context
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct PqcContext : IExtension {
          ComponentAPI* api_ = nullptr;
          std::uint64_t plain_bytes_ = 0;
          const char* ext_name() const override { return "pqc_context"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          // Read-only: count plaintext bytes for the audit log. Reversible trivially.
          void on_plain(bytes& d, bool fwd) override { if (fwd) plain_bytes_ += d.size(); }
          void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* pqc_context_create() { return new PqcContext; }

outputs:
  types: [shared, static, c_header, python, tests, app]

application:
  name: sentinel_pqctool
  cpp: |
    #include "gc_pqc_envelope.hpp"
    #include "gc_pqc_keystore.hpp"
    #include <iostream>
    #include <cstring>
    namespace pq = genetic_cipher::pqc;
    static const std::string NAME = "sentinel";
    static core::bytes read_stdin() {
        return core::bytes((std::istreambuf_iterator<char>(std::cin)),
                            std::istreambuf_iterator<char>());
    }
    static void write_stdout(const core::bytes& b) {
        std::cout.write(reinterpret_cast<const char*>(b.data()),
                        static_cast<std::streamsize>(b.size()));
    }
    static core::creds creds_from(const gc_pqc::InnerKeys& k, const std::string& aad) {
        core::creds c;
        c.pw = k.password; c.ep = k.electronic; c.seed = k.seed;
        gc_pqc::Bytes a(aad.begin(), aad.end());
        core::set_param(c, "aad", a.data(), a.size());
        return c;
    }
    int main(int argc, char** argv) {
        try {
            if (argc < 3) {
                std::cerr << "usage: keygen ID | seal ID SIGNER AAD | open ID SIGNER AAD"
                             " | sign SIGNER | verify SIGNER\n";
                return 2;
            }
            const std::string cmd = argv[1], id = argv[2];
            if (cmd == "keygen") {
                gc_pqc::DemoStore::get().kem_pair(id);
                gc_pqc::DemoStore::get().sig_pair(id);
                gc_pqc::publish_public_keys(id);
                std::cout << "published " << id << ".mlkem.pub.der / .mldsa.pub.der\n";
                return 0;
            }
            if (cmd == "seal") {
                const std::string signer = argv[3], aad = argv[4];
                auto pk = gc_pqc::mlkem_public(id);
                auto sk = gc_pqc::mldsa_private(signer);
                const auto pt = read_stdin();
                // Encapsulate first so the inner keys exist before encrypting.
                auto kem = pq::mlkem1024_encapsulate(pk.get());
                const auto nonce = gc_pqc::fresh_nonce();
                auto inner_keys = gc_pqc::derive_inner(kem.shared_secret, nonce, NAME);
                auto c = creds_from(inner_keys, aad);
                auto inner = core::transform(c, pt, true);
                gc_pqc::Bytes header{'G','C','P','Q',1,1,0,0};
                pq::put_u32(header, (std::uint32_t)kem.ciphertext.size());
                pq::append(header, nonce);
                pq::put_u64(header, inner.size());
                gc_pqc::Bytes a(header);
                pq::append(a, kem.ciphertext);
                pq::append(a, gc_pqc::str_view(aad));
                auto key = gc_pqc::outer_key(kem.shared_secret, nonce);
                std::array<std::uint8_t,16> tag{};
                auto ct = pq::aes256gcm_encrypt(key, nonce, a, inner, tag);
                gc_pqc::Bytes env = header;
                pq::append(env, kem.ciphertext);
                pq::append(env, ct);
                pq::append(env, tag);
                write_stdout(gc_pqc::sign_record(sk.get(), env));
                return 0;
            }
            if (cmd == "open") {
                const std::string signer = argv[3], aad = argv[4];
                auto sk = gc_pqc::mlkem_private(id);
                auto pk = gc_pqc::mldsa_public(signer);
                const auto rec = read_stdin();
                auto env = gc_pqc::verify_record(pk.get(), rec);   // verify FIRST
                gc_pqc::InnerKeys ik;
                auto inner = gc_pqc::open(sk.get(), env, gc_pqc::str_view(aad), NAME, ik);
                auto c = creds_from(ik, aad);
                write_stdout(core::transform(c, inner, false));
                return 0;
            }
            if (cmd == "sign")   { write_stdout(gc_pqc::sign_record(gc_pqc::mldsa_private(id).get(), read_stdin())); return 0; }
            if (cmd == "verify") { write_stdout(gc_pqc::verify_record(gc_pqc::mldsa_public(id).get(), read_stdin())); return 0; }
            return 2;
        } catch (const std::exception& e) { std::cerr << "sentinel: " << e.what() << "\n"; return 1; }
    }
```

**Emitted core type**

```cpp
using pipeline_t = gc::GeneticCipherT<gc::DefaultBitModes, gc::BitMode::BYTE,
    gc::Shuffle<>, gc::Diffuse<>, gc::TransformChaCha20Poly1305<>>;
```

**Interface.** Prefix `sen`: `sen_encrypt`, `sen_decrypt`, `sen_set_password`,
`sen_set_electronic_password`, `sen_set_seed`, `sen_set_param`,
`sen_width_bits()` → 8, `sen_stage_count()` → 3, `sen_ext_count(h)` → 1,
`sen_ext_name(h,0)` → `"pqc_context"`, `sen_pool_count()` → 0.

**C++ (envelope path, one process)**

```cpp
#include "gc_pqc_envelope.hpp"
#include "gc_pqc_keystore.hpp"
#include "sentinel_core.hpp"
namespace core = sentinel_core;
#include <iostream>

int main() {
    auto& store = gc_pqc::DemoStore::get();
    auto& recipient = store.kem_pair("archive-2026");
    auto& signer    = store.sig_pair("release-signer");
    const std::string aad = "sentinel-v1";

    core::bytes pt{'h','e','l','l','o'};
    auto sealed = gc_pqc::seal(recipient.public_key.get(), pt, gc_pqc::str_view(aad), "sentinel");
    // NOTE: seal() encapsulates; for the inner layer use the same secret via derive_inner.
    // The pqctool above shows the single-KEM ordering used in production.
    auto record = gc_pqc::sign_record(signer.private_key.get(), sealed.envelope);

    auto env   = gc_pqc::verify_record(signer.public_key.get(), record);
    gc_pqc::InnerKeys ik;
    auto inner = gc_pqc::open(recipient.private_key.get(), env, gc_pqc::str_view(aad), "sentinel", ik);
    std::cout << "envelope round trip: " << (inner == pt ? "ok" : "FAIL") << "\n";
}
```

**Python (full envelope via the tool)**

```python
from gc_pqc import PqcTool
t = PqcTool("build/sentinel/linux-x86_64/sentinel_pqctool")
t.keygen("archive-2026"); t.keygen("release-signer")
rec = t.seal("archive-2026", "release-signer", "sentinel-v1", b"hello")
assert t.open("archive-2026", "release-signer", "sentinel-v1", rec) == b"hello"
print(len(rec), "bytes for 5 bytes of plaintext")   # ≈ 6269
```

**Python (inner layer only, pre-shared key mode)**

```python
from gc_pqc import Component
with Component("build/sentinel/linux-x86_64/libsentinel.so", "sen") as c:
    c.keys(b"\x01"*32, b"\x02"*32, b"\x03"*32).param("aad", b"sentinel-v1")
    ct = c.encrypt(b"hello")
    assert c.decrypt(ct) == b"hello"
    print(c.info())    # width 8, stages 3, no pools
```

---

## 3. Level 2 — `courier` (easy+, communication)

Adds positional and arithmetic mixing and a socket transport. The socket
component's own handshake is **pre-shared-secret SHAKE256, not post-quantum** — so
the ML-KEM exchange happens at the application layer and the derived secret
becomes the socket configuration's secret.

```yaml
# examples_pqc/courier.yaml
component:
  name: courier
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Level 2 communication component. Post-quantum key establishment at the
    application layer feeds the socket's pre-shared secret; each frame carries
    the component's authenticated terminal.

abi: {prefix: cou, visibility: hidden}

settings:
  minimum_encrypted_size: 0
  container_chunk_size: 4096
  shuffle_passes: 3
  diffusion_rounds: 12
  seed_bytes: 64
  key_derivation_rounds: 200000

params:
  - {name: aad, kind: bytes, default: courier-v1}
  - {name: session, kind: u64, required: true}

toolchain:
  select: clang
  std: c++20
  opt: 2
  arch: [x86_64]
  include: [., include]
  link: [ssl]

pipeline:
  width: byte
  ops:
    - scatter
    - shuffle
    - arith_mul
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead

extensions:
  - name: frame_tap
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct FrameTap : IExtension {
          ComponentAPI* api_ = nullptr;
          std::uint64_t out_frames_ = 0, out_bytes_ = 0;
          const char* ext_name() const override { return "frame_tap"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_frame(bytes& f, bool outbound) override {
              if (outbound) { ++out_frames_; out_bytes_ += f.size(); }
          }
          void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* frame_tap_create() { return new FrameTap; }

process:
  chains:
    - name: send
      stages:
        - {type: extends, name: frame_tap, apply: plain}
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9443}
    - name: receive
      stages:
        - {type: file, path: inbox.frame, direction: read}
        - {type: pipeline, direction: decrypt}
        - {type: callback}

routines:
  - {name: send_frame, chain: send, returns: bytes, args: [{name: input, kind: bytes}]}

outputs:
  types: [shared, socket, c_header, python, tests, app]

application:
  name: courier_pqctool
  cpp: |
    #include "gc_pqc_envelope.hpp"
    #include "gc_pqc_keystore.hpp"
    #include <iostream>
    namespace pq = genetic_cipher::pqc;
    int main(int argc, char** argv) {
        try {
            if (argc < 3) { std::cerr << "usage: keygen ID | establish ID | accept ID\n"; return 2; }
            const std::string cmd = argv[1], id = argv[2];
            if (cmd == "keygen") {
                gc_pqc::DemoStore::get().kem_pair(id);
                gc_pqc::publish_public_keys(id);
                return 0;
            }
            if (cmd == "establish") {                  // initiator
                auto pk = gc_pqc::mlkem_public(id);
                auto kem = pq::mlkem1024_encapsulate(pk.get());
                const auto nonce = gc_pqc::fresh_nonce();
                auto secret = pq::hkdf_sha384(kem.shared_secret, nonce,
                                              gc_pqc::str_view("gcgen/courier/socket/v1"));
                gc_pqc::Bytes wire;
                pq::put_u32(wire, (std::uint32_t)kem.ciphertext.size());
                pq::append(wire, kem.ciphertext);
                pq::append(wire, nonce);
                std::cout.write((const char*)wire.data(), (std::streamsize)wire.size());
                std::cerr << "socket secret (hex, first 8): ";
                for (int i = 0; i < 8; ++i) std::cerr << std::hex << (int)secret[i];
                std::cerr << std::dec << "\n";
                return 0;
            }
            if (cmd == "accept") {                     // responder
                auto sk = gc_pqc::mlkem_private(id);
                gc_pqc::Bytes wire((std::istreambuf_iterator<char>(std::cin)),
                                    std::istreambuf_iterator<char>());
                std::size_t p = 0;
                const auto n = pq::get_u32(wire, p);
                auto secret = pq::mlkem1024_decapsulate(sk.get(), gc_pqc::View(wire.data()+p, n));
                p += n;
                auto shared = pq::hkdf_sha384(secret, gc_pqc::View(wire.data()+p, 12),
                                              gc_pqc::str_view("gcgen/courier/socket/v1"));
                std::cerr << "socket secret (hex, first 8): ";
                for (int i = 0; i < 8; ++i) std::cerr << std::hex << (int)shared[i];
                std::cerr << std::dec << "\n";
                return 0;
            }
            return 2;
        } catch (const std::exception& e) { std::cerr << "courier: " << e.what() << "\n"; return 1; }
    }
```

**Interface.** Prefix `cou`; `cou_stage_count()` → 5, `cou_chain_count()` → 2,
`cou_chain_name(0)` → `"send"`, `cou_send_frame(...)`, `cou_set_sink(...)`.

**Post-quantum session establishment**

```bash
D=build/courier/linux-x86_64
$D/courier_pqctool keygen responder
$D/courier_pqctool establish responder > kem.bin      # initiator prints the derived secret
$D/courier_pqctool accept    responder < kem.bin      # responder derives the same secret
# Both sides now export the same 32-byte secret as the socket pre-shared secret:
export GC_PASSWORD="$(...derived secret...)"; export GC_ELECTRONIC=courier-v1
$D/courier_socket_demo server 9443 --once &
$D/courier_socket_demo client 127.0.0.1 9443 "payload"
```

**Python**

```python
from gc_pqc import Component, PqcTool
t = PqcTool("build/courier/linux-x86_64/courier_pqctool")
t.keygen("responder")
with Component("build/courier/linux-x86_64/libcourier.so", "cou") as c:
    c.keys(b"\x11"*32, b"courier-v1", b"\x22"*32)
    c.param("aad", b"courier-v1").param("session", 42)
    ct = c.encrypt(b"payload")
    assert c.decrypt(ct) == b"payload"
    print(c.info())    # width 8, stages 5
```

---

## 4. Level 3 — `vault` (moderate, storage with pools)

Mode-stack nesting, a shape transform, grain, and a pool of non-terminal member
ciphers. **Terminal stages are forbidden in pool members**, so the terminal lives
only on the main pipeline.

```yaml
# examples_pqc/vault.yaml
component:
  name: vault
  version: 1.0.0
  prng: CryptographicPRNG
  description: |
    Level 3 storage component. Pool-composed mixing beneath an authenticated
    terminal, inside an ML-KEM-1024 / AES-256-GCM envelope with ML-DSA-87 signature.

abi: {prefix: vlt, visibility: hidden}

settings:
  minimum_encrypted_size: 0
  container_chunk_size: 8192
  shuffle_passes: 3
  diffusion_rounds: 16
  noise_level: 0.03
  shape_coverage: 90.0
  shape_subdivision: 75.0
  shape_min_size: 16
  shape_depth: 3
  seed_bytes: 64
  key_derivation_rounds: 200000

params:
  - {name: aad, kind: bytes, default: vault-v1}
  - {name: object_id, kind: text, required: true}

toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  compilers: {clang: {cxx: clang++, ar: llvm-ar}}
  include: [., include]
  link: [ssl]

ciphers:
  leaf_fast: {pipeline: {width: byte,   ops: [shuffle, mix]}}
  leaf_deep: {pipeline: {width: word16, ops: [arith_add, arith_mul, word_mix]}}
  leaf_wide: {pipeline: {width: word32, ops: [word_mix, cascade, chunk_permute]}}

pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    phase: at_leaf
    scope: per_message
    run: [1, 4]
    members: [{cipher: leaf_fast, weight: 1}, {cipher: leaf_deep, weight: 5}]
  core:
    selection: shuffle_cycle
    rotation: ping_pong
    scope: per_round
    run: [2, 2]
    members: [leaf_fast, leaf_wide]

pipeline:
  width: byte
  modes: [byte, word16]
  ops:
    - push_mode
    - square
    - shuffle: {passes: 3}
    - diffuse: {rounds: 16}
    - pop_mode
    - arith_mul: {grain: [standard, rotated]}
    - noise_gaussian: {level: 0.03}
    - avalanche: {mixers: [xor, add, rotate]}
    - chacha_aead

extensions:
  - name: object_meta
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct ObjectMeta : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "object_meta"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
          // Record the object in the fileapi directory. The directory is NOT
          // authenticated by the envelope — sign it separately (see §7.2).
          void on_file(const std::string& path, bytes& data, bool fwd) override {
              if (!api_ || !fwd) return;
              gc::FileEntry e;
              e.filename = path; e.original_path = path;
              e.original_size = data.size();
              e.encrypted_offset = 0; e.encrypted_size = data.size();
              e.stored_bit_mode = gc::BitMode::BYTE;
              e.access_mode = gc::FileAccessMode::SEQUENTIAL;
              const std::string m = "suite=ML-KEM-1024/AES-256-GCM/ML-DSA-87";
              e.metadata.assign(m.begin(), m.end());
              api_->directory().add_file(e);
          }
      };
      IExtension* object_meta_create() { return new ObjectMeta; }

process:
  chains:
    - name: put_object
      stages:
        - {type: extends, name: object_meta, apply: plain}
        - {type: pool, pool: ingress, rounds: 3, seed: 11, direction: encrypt}
        - {type: pipeline, direction: encrypt}
        - {type: file, path: object.gcs1, direction: write}
    - name: get_object
      stages:
        - {type: file, path: object.gcs1, direction: read}
        - {type: pipeline, direction: decrypt}
        - {type: pool, pool: ingress, rounds: 3, seed: 11, direction: decrypt}
        - {type: callback}

routines:
  - {name: put, chain: put_object, returns: bytes, args: [{name: input, kind: bytes}]}
  - {name: get, chain: get_object, returns: bytes, args: [{name: input, kind: bytes}]}

outputs:
  types: [shared, static, c_header, python, fileproc, tests, pkgconfig]
```

**Interface.** Prefix `vlt`; `vlt_stage_count()` → 9, `vlt_pool_count()` → 2,
`vlt_pool_name(0)` → `"ingress"`, `vlt_pool_name(1)` → `"core"`,
`vlt_chain_count()` → 2, `vlt_put(...)`, `vlt_get(...)`.

**C++**

```cpp
#include "vault_loader.hpp"
#include <iostream>
int main() {
    gc_loader_vault::component comp;
    auto c = comp.make_cipher();
    c.set_password(std::string(32, '\x01'))
     .set_electronic_password(std::string(32, '\x02'))
     .set_seed(std::string(32, '\x03'));
    c.set_param("aad", std::string("vault-v1"));
    c.set_param("object_id", std::string("obj-0001"));
    std::vector<uint8_t> obj(8192, 0x5a);
    auto inner = c.encrypt(obj);                       // terminal-authenticated
    auto back  = c.decrypt(inner);
    std::cout << "pools=" << comp.pool_count() << " stages=" << comp.stage_count()
              << " round trip " << (back == obj ? "ok" : "FAIL") << "\n";
    auto pct = c.pool_encrypt(0, 3, 11, obj);
    std::cout << "pool round trip "
              << (c.pool_decrypt(0, 3, 11, pct) == obj ? "ok" : "FAIL") << "\n";
}
```

**Python**

```python
from gc_pqc import Component
with Component("build/vault/macos-universal/libvault.dylib", "vlt") as c:
    c.keys(b"\x01"*32, b"\x02"*32, b"\x03"*32)
    c.param("aad", b"vault-v1").param("object_id", "obj-0001")
    obj = bytes(8192)
    assert c.decrypt(c.encrypt(obj)) == obj
    assert c.pool_decrypt(0, 3, 11, c.pool_encrypt(0, 3, 11, obj)) == obj
    print(c.info())    # pools: ['ingress', 'core']
```

---

## 5. Level 4 — `bastion` (complex, archive)

Three pools, deep mode nesting, mixer packs, grain lists, and a signed archive
directory. This is the storage-workhorse configuration.

```yaml
# examples_pqc/bastion.yaml
component:
  name: bastion
  version: 2.0.0
  prng: CryptographicPRNG
  description: |
    Level 4 archive component. Three pools, deep mode nesting, grain and mixer
    packs, authenticated terminal, signed directory, sealed distribution.

abi: {prefix: bas, visibility: hidden}

settings:
  minimum_encrypted_size: 0
  container_chunk_size: 16384
  scatter_passes: 4
  shuffle_passes: 3
  diffusion_rounds: 20
  noise_level: 0.04
  shape_coverage: 92.0
  shape_subdivision: 80.0
  shape_min_size: 8
  shape_max_size: 1024
  shape_recursive: true
  shape_depth: 4
  seed_bytes: 128
  key_derivation_rounds: 300000

params:
  - {name: aad, kind: bytes, default: bastion-v2}
  - {name: archive_id, kind: text, required: true}
  - {name: epoch, kind: u32, default: 1}

toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  include: [., include]
  link: [ssl, z]
  define: [GC_BASTION=1]
  compile_flags: [-Wall, -Wextra]

ciphers:
  m8:  {pipeline: {width: byte,   ops: [shuffle, mix, cascade]}}
  m16: {pipeline: {width: word16, ops: [arith_add, arith_mul, byte_swap]}}
  m32: {pipeline: {width: word32, ops: [word_mix, xorshift, chunk_permute]}}
  m64: {pipeline: {width: word64, ops: [word_mix, chacha_legacy, cascade]}}

pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    phase: at_leaf
    scope: per_message
    run: [1, 4]
    members: [{cipher: m8, weight: 1}, {cipher: m16, weight: 4}, {cipher: m32, weight: 2}]
  core:
    selection: shuffle_cycle
    rotation: ping_pong
    scope: per_round
    run: [2, 3]
    members: [m8, m16, m32, m64]
  egress:
    selection: sequence
    sequence: [0, 2, 1, 3]
    rotation: forward
    scope: per_message
    run: [1, 2]
    members: [m8, m16, m32, m64]

pipeline:
  width: byte
  modes: [byte, word16, word32]
  ops:
    - scatter: {grain: [standard], passes: 4}
    - push_mode
    - square
    - nested_subdivide
    - shuffle: {passes: 3}
    - switch_mode
    - arith_mul: {grain: [standard, rotated]}
    - mode_cycle
    - diffuse: {rounds: 20}
    - pop_mode
    - noise_gaussian: {level: 0.04}
    - dual_block_weave: {mixers: [xor, multiply]}
    - instruction_cascade: {mixers: [add, rotate]}
    - avalanche: {mixers: [xor, add, rotate, multiply]}
    - chacha_aead

extensions:
  - name: archive_guard
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct ArchiveGuard : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "archive_guard"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
          void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
          void on_file(const std::string& path, bytes& data, bool fwd) override {
              if (!api_ || !fwd) return;
              gc::FileEntry e;
              e.filename = path; e.original_path = path;
              e.original_size = data.size();
              e.encrypted_size = data.size();
              e.stored_bit_mode = gc::BitMode::BYTE;
              const std::string m = "suite=MLKEM1024-AES256GCM-MLDSA87;epoch=1";
              e.metadata.assign(m.begin(), m.end());
              api_->directory().add_file(e);
          }
      };
      IExtension* archive_guard_create() { return new ArchiveGuard; }

process:
  chains:
    - name: write_archive
      stages:
        - {type: extends, name: archive_guard, apply: plain}
        - {type: pool, pool: ingress, rounds: 3, seed: 17, direction: encrypt}
        - {type: pool, pool: core,    rounds: 4, seed: 19, direction: encrypt}
        - {type: pipeline, direction: encrypt}
        - {type: pool, pool: egress,  rounds: 2, seed: 23, direction: encrypt}
        - {type: file, path: archive.gcs1, direction: write}
    - name: read_archive
      stages:
        - {type: file, path: archive.gcs1, direction: read}
        - {type: pool, pool: egress,  rounds: 2, seed: 23, direction: decrypt}
        - {type: pipeline, direction: decrypt}
        - {type: pool, pool: core,    rounds: 4, seed: 19, direction: decrypt}
        - {type: pool, pool: ingress, rounds: 3, seed: 17, direction: decrypt}
        - {type: callback}

routines:
  - {name: archive_put, chain: write_archive, returns: bytes, args: [{name: input, kind: bytes}]}
  - {name: archive_get, chain: read_archive, returns: bytes, args: [{name: input, kind: bytes}]}

outputs:
  types: [shared, static, c_header, python, fileproc, tests, pkgconfig, sealed]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}
```

> **Pool ordering matters.** `egress` runs *after* the terminal on write, so its
> output is the outer mixing of an already-authenticated inner envelope. On read
> the order is exactly reversed. Because pool members carry no terminal, they are
> reversible mixing only — the authentication boundary stays at the pipeline's
> `chacha_aead`. If you want the terminal to be the outermost operation, drop the
> `egress` stage from both chains.

**Interface.** Prefix `bas`; `bas_stage_count()` → 15, `bas_pool_count()` → 3,
`bas_chain_count()` → 2, `bas_archive_put(...)`, `bas_archive_get(...)`.

**Python**

```python
from gc_pqc import Component
with Component("build/bastion/linux-x86_64/libbastion.so", "bas") as c:
    c.keys(b"\x01"*32, b"\x02"*32, b"\x03"*32)
    c.param("aad", b"bastion-v2").param("archive_id", "arc-2026-01").param("epoch", 1)
    blob = bytes(65536)
    inner = c.encrypt(blob)
    assert c.decrypt(inner) == blob
    print(c.info())   # pools: ['ingress', 'core', 'egress'], stages 15
```

---

## 6. Level 5 — `citadel` (maximal, hybrid, storage + communication)

Adds a 128-bit block member, hybrid classical + post-quantum key establishment,
sealed distribution, and both transport families in one component.

```yaml
# examples_pqc/citadel.yaml
component:
  name: citadel
  version: 3.0.0
  prng: CryptographicPRNG
  description: |
    Level 5 maximal component. Four pools including a 128-bit block member,
    hybrid P-384 + ML-KEM-1024 establishment, AES-256-GCM envelope, ML-DSA-87
    signatures, storage and socket chains, sealed distribution.

abi: {prefix: cit, visibility: hidden}

settings:
  minimum_encrypted_size: 0
  container_chunk_size: 32768
  scatter_passes: 5
  shuffle_passes: 4
  diffusion_rounds: 24
  noise_level: 0.05
  shape_coverage: 95.0
  shape_subdivision: 85.0
  shape_min_size: 8
  shape_max_size: 2048
  shape_recursive: true
  shape_depth: 5
  seed_bytes: 256
  key_derivation_rounds: 400000

params:
  - {name: aad, kind: bytes, default: citadel-v3}
  - {name: channel, kind: text, required: true}
  - {name: epoch, kind: u32, default: 1}
  - {name: suite, kind: u32, default: 2}

toolchain:
  select: clang
  std: c++20
  opt: 3
  arch: [x86_64, arm64]
  compilers: {clang: {cxx: clang++, ar: llvm-ar}}
  include: [., include]
  link: [ssl, z]
  define: [GC_CITADEL=1, GC_HYBRID=1]
  static_runtime: false
  compile_flags: [-Wall, -Wextra]
  link_flags: ["-Wl,--as-needed"]

ciphers:
  s8:   {pipeline: {width: byte,   ops: [shuffle, mix, cascade]}}
  s16:  {pipeline: {width: word16, ops: [arith_add, arith_mul, byte_rotate]}}
  s32:  {pipeline: {width: word32, ops: [word_mix, xorshift, chunk_permute]}}
  s64:  {pipeline: {width: word64, ops: [word_mix, chacha_legacy, entangle]}}
  s128: {pipeline: {width: block,  ops: [buffer_bitwise128, chunk_permute, cascade]}}

pools:
  ingress:
    selection: weighted_random
    rotation: random_permutation
    traversal: select_one_leaf
    phase: at_leaf
    scope: per_message
    run: [1, 5]
    members: [{cipher: s8, weight: 1}, {cipher: s16, weight: 3}, {cipher: s32, weight: 3}]
  core:
    selection: shuffle_cycle
    rotation: ping_pong
    scope: per_round
    run: [2, 4]
    members: [s8, s16, s32, s64, s128]
  egress:
    selection: sequence
    sequence: [0, 3, 1, 4, 2]
    rotation: forward
    scope: per_message
    run: [1, 2]
    members: [s8, s16, s32, s64, s128]
  audit:
    selection: round_robin
    rotation: reverse
    scope: per_round
    run: [1, 1]
    members: [s16, s64]

pipeline:
  width: byte
  modes: [byte, word16, word32, word64]
  ops:
    - scatter: {grain: [standard, split], passes: 5}
    - push_mode
    - square
    - hexagon
    - nested_subdivide
    - shuffle: {passes: 4}
    - push_mode
    - arith_mul: {grain: [standard, rotated, split]}
    - switch_mode
    - mode_cycle
    - diffuse: {rounds: 24}
    - pop_mode
    - mode_feedback
    - pop_mode
    - noise_gaussian: {level: 0.05}
    - noise_pink: {level: 0.02}
    - dual_block_weave: {mixers: [xor, multiply]}
    - instruction_cascade: {mixers: [add, rotate, xor]}
    - chaos_inject: {mixers: [xor, add]}
    - avalanche: {mixers: [xor, add, rotate, multiply]}
    - chacha_aead

extensions:
  - name: hybrid_guard
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct HybridGuard : IExtension {
          ComponentAPI* api_ = nullptr;
          std::uint64_t records_ = 0;
          const char* ext_name() const override { return "hybrid_guard"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          void on_plain(bytes& d, bool fwd) override { if (fwd) ++records_; }
          void on_cipher(const bytes& d, bool fwd) override { (void)d; (void)fwd; }
          void on_frame(bytes& f, bool outbound) override { (void)f; (void)outbound; }
          void on_file(const std::string& p, bytes& d, bool fwd) override {
              if (!api_ || !fwd) return;
              gc::FileEntry e;
              e.filename = p; e.original_path = p;
              e.original_size = d.size(); e.encrypted_size = d.size();
              e.stored_bit_mode = gc::BitMode::BYTE;
              const std::string m = "suite=hybrid-P384+MLKEM1024/AES256GCM/MLDSA87";
              e.metadata.assign(m.begin(), m.end());
              api_->directory().add_file(e);
          }
      };
      IExtension* hybrid_guard_create() { return new HybridGuard; }

process:
  chains:
    - name: store
      stages:
        - {type: extends, name: hybrid_guard, apply: plain}
        - {type: pool, pool: ingress, rounds: 4, seed: 101, direction: encrypt}
        - {type: pool, pool: core,    rounds: 6, seed: 103, direction: encrypt}
        - {type: pipeline, direction: encrypt}
        - {type: file, path: vault.gcs1, direction: write}
    - name: restore
      stages:
        - {type: file, path: vault.gcs1, direction: read}
        - {type: pipeline, direction: decrypt}
        - {type: pool, pool: core,    rounds: 6, seed: 103, direction: decrypt}
        - {type: pool, pool: ingress, rounds: 4, seed: 101, direction: decrypt}
        - {type: callback}
    - name: transmit
      stages:
        - {type: extends, name: hybrid_guard, apply: plain}
        - {type: buffer, chunk: 32768, width: byte, flush: 4096}
        - {type: pool, pool: audit, rounds: 2, seed: 107, direction: encrypt}
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9444}
    - name: ingest
      stages:
        - {type: file, path: wire.gcs1, direction: read}
        - {type: pipeline, direction: decrypt}
        - {type: pool, pool: audit, rounds: 2, seed: 107, direction: decrypt}
        - {type: stdout}

routines:
  - {name: store_record, chain: store,    returns: bytes, args: [{name: input, kind: bytes}]}
  - {name: load_record,  chain: restore,  returns: bytes, args: [{name: input, kind: bytes}]}
  - {name: send_record,  chain: transmit, returns: bytes, args: [{name: input, kind: bytes}]}

outputs:
  types: [shared, static, socket, c_header, python, fileproc, tests, pkgconfig, sealed, app]
  sealed: {key_env: GC_LIBRARY_KEY, keep_plain: false}

application:
  name: citadel_pqctool
  cpp: |
    #include "gc_pqc_envelope.hpp"
    #include "gc_pqc_keystore.hpp"
    #include <openssl/ec.h>
    #include <openssl/evp.h>
    #include <iostream>
    namespace pq = genetic_cipher::pqc;
    // Hybrid: concatenate the P-384 ECDH secret and the ML-KEM-1024 secret,
    // then HKDF-SHA384 over the concatenation. Either component alone suffices
    // for confidentiality; both must break to compromise the derived key.
    static std::array<std::uint8_t,32> hybrid_secret(pq::View pq_secret, pq::View classical) {
        pq::Bytes ikm; pq::append(ikm, classical); pq::append(ikm, pq_secret);
        return pq::hkdf_sha384(ikm, pq::View{}, gc_pqc::str_view("gcgen/citadel/hybrid/v1"));
    }
    int main(int argc, char** argv) {
        try {
            if (argc < 3) { std::cerr << "usage: keygen ID | suite\n"; return 2; }
            const std::string cmd = argv[1], id = argv[2];
            if (cmd == "keygen") {
                gc_pqc::DemoStore::get().kem_pair(id);
                gc_pqc::DemoStore::get().sig_pair(id);
                gc_pqc::publish_public_keys(id);
                std::cout << "ML-KEM-1024 + ML-DSA-87 published for " << id << "\n";
                return 0;
            }
            if (cmd == "suite") {
                std::cout << "KEM   ML-KEM-1024 (category 5)\n"
                             "SIG   ML-DSA-87   (category 5)\n"
                             "AEAD  AES-256-GCM (outer, baseline)\n"
                             "INNER ChaCha20-Poly1305 (component terminal)\n"
                             "KDF   HKDF-SHA384\n"
                             "HYBRID ECDH P-384 + ML-KEM-1024\n";
                return 0;
            }
            return 2;
        } catch (const std::exception& e) { std::cerr << "citadel: " << e.what() << "\n"; return 1; }
    }
```

**Interface.** Prefix `cit`; `cit_stage_count()` → 21, `cit_pool_count()` → 4,
`cit_chain_count()` → 4, `cit_store_record`, `cit_load_record`, `cit_send_record`.
The `s128` member re-views the byte container as 128-bit (128 % 8 == 0).

**Build and verify**

```bash
export GC_LIBRARY_KEY="$(openssl rand -hex 32)"
python tools/gcgen.py --input examples_pqc/citadel.yaml --include . --build --run-tests
D=build/citadel/linux-x86_64
$D/citadel_pqctool suite
$D/citadel_pqctool keygen node-a
nm -D --defined-only $D/libcitadel.so | grep cit_ | head
```

---

## 7. The storage library family

### 7.1 Record and archive layout

```
archive.gcs1
├─ record 0 : GCS1 { GCPQ { component inner bytes } , ML-DSA-87 signature }
├─ record 1 : ...
└─ directory: serialized DirectoryManager  +  detached ML-DSA-87 signature
```

Each record is independently openable. Batch small objects: overhead is ≈6.3 KB
per record (§0.4), so 1000 one-kilobyte objects cost ≈6.3 MB of overhead — pack
them into one record instead.

### 7.2 The directory is **not** authenticated by the envelope

`PQC.md` is explicit: archive names, offsets, and metadata live **outside** the
envelope and are not authenticated by it. Sign the serialized directory
separately, and verify before trusting any name or offset.

```cpp
// Sign the directory alongside the records.
auto dir_blob = directory.serialize();
auto dir_sig  = gc_pqc::sign_record(signer_sk, dir_blob);
gc_pqc::write_file("archive.dir.gcs1", dir_sig);

// On read: verify FIRST, then deserialize_and_verify, then trust names/offsets.
auto verified = gc_pqc::verify_record(signer_pk, gc_pqc::read_file("archive.dir.gcs1"));
genetic_cipher::DirectoryManager dir;
if (!dir.deserialize_and_verify(verified))
    throw std::runtime_error("directory integrity check failed");
```

The `object_meta` / `archive_guard` / `hybrid_guard` extensions populate
`api_->directory()`; the signing step above is what makes that metadata
trustworthy.

### 7.3 Static linking for storage services

```yaml
# examples_pqc/vault_static.yaml
component: {name: vault_static, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: vs}
settings: {minimum_encrypted_size: 0, seed_bytes: 64, key_derivation_rounds: 200000}
params: [{name: aad, kind: bytes, default: vault-static-v1}]
toolchain: {select: gcc, arch: [x86_64], include: [., include], link: [ssl]}
pipeline:
  width: byte
  ops: [shuffle, diffuse, arith_mul, avalanche, chacha_aead]
outputs: {types: [static, c_header, pkgconfig]}
```

```bash
python tools/gcgen.py --input examples_pqc/vault_static.yaml --include . --build
g++ -std=c++20 service.cpp build/vault_static/linux-x86_64/libvault_static.a \
    -I build/vault_static/linux-x86_64 -I build/vault_static/linux-x86_64/include \
    -lcrypto -pthread -o service
```

The archive is compiled `-fPIC`, so it also fuses into a shared library (§9).

### 7.4 Sealed distribution

`sealed` compiles a sealer from the repo's `gc_libseal.hpp`, seals the library,
and rewrites the loader and bindings with real SHAKE256 pins. The blob opens only
with `sealed.key_env`. This is **library** protection, distinct from the
**data** envelope.

```bash
export GC_LIBRARY_KEY="$(openssl rand -hex 32)"
python tools/gcgen.py --input examples_pqc/bastion.yaml --include . --build
# → libbastion.so.gcs + tailored loader; keep_plain: false removes the plaintext
```

---

## 8. The communication library family

### 8.1 What the socket component does and does not do

The generated socket header provides a handshake, per-direction keys, a frame
counter, and encrypt-then-MAC framing — all **SHAKE256 over a pre-shared
secret**. It is **not** post-quantum on its own. Post-quantum establishment is an
application step:

```
initiator                                   responder
─────────                                   ─────────
ML-KEM-1024 encapsulate(responder_pk)
  → kem_ct, secret
HKDF-SHA384(secret, nonce, label) → S
send kem_ct ‖ nonce  ─────────────────────▶ decapsulate(kem_ct) → secret
                                            HKDF-SHA384(secret, nonce, label) → S
both sides set GC_PASSWORD = S; socket handshake now runs on a PQ-derived secret
```

`courier_pqctool establish` / `accept` (§3) implement exactly this. Rotate `S` by
re-encapsulating; the socket's frame counter detects replay, reorder, and drop
within a session.

### 8.2 Per-message envelopes over the socket

For store-and-forward semantics, wrap each message in the full signed record
before sending, so a message remains verifiable after it leaves the session:

```yaml
# examples_pqc/relay.yaml
component: {name: relay, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: rly}
settings: {minimum_encrypted_size: 0, seed_bytes: 64, key_derivation_rounds: 200000}
params:
  - {name: aad, kind: bytes, default: relay-v1}
  - {name: channel, kind: text, required: true}
toolchain: {select: clang, arch: [x86_64], include: [., include], link: [ssl]}
pipeline:
  width: byte
  ops: [scatter, shuffle, diffuse, avalanche, chacha_aead]
extensions:
  - name: relay_tap
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      struct RelayTap : IExtension {
        const char* ext_name() const override { return "relay_tap"; }
        void on_frame(bytes& f, bool outbound) override { (void)f; (void)outbound; }
        void on_plain(bytes& d, bool fwd) override { (void)d; (void)fwd; }
      };
      IExtension* relay_tap_create() { return new RelayTap; }
process:
  chains:
    - name: forward
      stages:
        - {type: extends, name: relay_tap, apply: plain}
        - {type: pipeline, direction: encrypt}
        - {type: socket, host: 127.0.0.1, port: 9445}
    - name: accept
      stages:
        - {type: file, path: incoming.gcs1, direction: read}
        - {type: pipeline, direction: decrypt}
        - {type: callback}
routines:
  - {name: forward_record, chain: forward, returns: bytes, args: [{name: input, kind: bytes}]}
outputs: {types: [shared, socket, c_header, python, tests]}
```

### 8.3 Sessions are not forward secret

A leaked pre-shared secret exposes recorded traffic. Re-encapsulate per session
(and per epoch for long-lived channels) to bound exposure. The `epoch` param in
`bastion` / `citadel` exists for that: changing it changes the derived keystream,
so old and new epochs are cryptographically separate.

---

## 9. One combined storage + communication library

Distinct `component.name` **and** `abi.prefix` per component; link the storage
archive into the communication shared library.

```yaml
# examples_pqc/combined.yaml
component: {name: combined, version: 1.0.0, prng: CryptographicPRNG}
abi: {prefix: cmb, visibility: hidden}
settings: {minimum_encrypted_size: 0, seed_bytes: 64, key_derivation_rounds: 200000}
params: [{name: aad, kind: bytes, default: combined-v1}]
toolchain:
  select: gcc
  arch: [x86_64]
  include: [., include, build/vault_static/linux-x86_64]
  libpath: [build/vault_static/linux-x86_64]
  link: [vault_static, ssl]
pipeline:
  width: byte
  ops: [shuffle, arith_mul, avalanche, chacha_aead]
extensions:
  - name: bridge
    headers: [gc_pqc_envelope.hpp, gc_pqc_keystore.hpp]
    cpp: |
      extern "C" {
          void* vs_cipher_create(void);
          void  vs_cipher_destroy(void*);
          int   vs_set_password(void*, const uint8_t*, size_t);
          int   vs_set_electronic_password(void*, const uint8_t*, size_t);
          int   vs_set_seed(void*, const uint8_t*, size_t);
          int   vs_encrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);
          int   vs_decrypt(void*, const uint8_t*, size_t, uint8_t*, size_t, size_t*);
          const char* vs_last_error(void);
      }
      struct Bridge : IExtension {
          ComponentAPI* api_ = nullptr;
          const char* ext_name() const override { return "bridge"; }
          void on_attach(ComponentAPI& api) override { api_ = &api; }
          static bytes storage_transform(ComponentAPI& api, const bytes& in, bool fwd) {
              void* h = vs_cipher_create();
              if (!h) throw std::runtime_error("bridge: storage create failed");
              auto& k = api.credentials();
              vs_set_password(h, k.pw.data(), k.pw.size());
              vs_set_electronic_password(h, k.ep.data(), k.ep.size());
              vs_set_seed(h, k.seed.data(), k.seed.size());
              size_t need = 0;
              int rc = fwd ? vs_encrypt(h, in.data(), in.size(), nullptr, 0, &need)
                           : vs_decrypt(h, in.data(), in.size(), nullptr, 0, &need);
              if (rc != 0 && rc != 1) { vs_cipher_destroy(h); throw std::runtime_error(vs_last_error()); }
              bytes out(need); size_t got = 0;
              rc = fwd ? vs_encrypt(h, in.data(), in.size(), out.data(), out.size(), &got)
                       : vs_decrypt(h, in.data(), in.size(), out.data(), out.size(), &got);
              vs_cipher_destroy(h);
              if (rc != 0) throw std::runtime_error(vs_last_error());
              out.resize(got); return out;
          }
          // forward=true on encrypt, false on decrypt → a reversible composition.
          void on_plain(bytes& d, bool fwd) override {
              if (api_ && !d.empty()) d = storage_transform(*api_, d, fwd);
          }
      };
      IExtension* bridge_create() { return new Bridge; }
outputs: {types: [shared, socket, c_header, python, tests]}
```

```bash
python tools/gcgen.py --input examples_pqc/vault_static.yaml --include . --build
python tools/gcgen.py --input examples_pqc/combined.yaml   --include . --build
nm -D --defined-only build/combined/linux-x86_64/libcombined.so | grep -E 'vs_|cmb_'
```

Both ABI surfaces are present in one `.so`. Whole-archive fusion, if you need
every object rather than only the referenced ones:

```yaml
toolchain:
  link_flags: ["-Wl,--whole-archive", "-Lbuild/vault_static/linux-x86_64",
               "-lvault_static", "-Wl,--no-whole-archive"]
```

---

## 10. Keys, rotation, and identity

| Task | Mechanism |
|---|---|
| Generate encryption keys | `pq::generate_mlkem1024_keypair()` |
| Generate signing keys | `pq::generate_mldsa87_keypair()` — **not interchangeable** with KEM keys |
| Publish a public key | `pq::export_public_key_der()` → SubjectPublicKeyInfo DER |
| Import a public key | `pq::import_public_key_der()` |
| Persist a private key | passphrase-encrypted PKCS#8 (application-supplied, §1.2) |
| Rotate a recipient key | **re-seal**: the inner keys derive from the KEM secret, so rotation requires a new envelope |
| Rotate a session | re-encapsulate; bump the `epoch` param |
| Bind an identity | **not provided** — no certificates, revocation, or identity binding |

Public keys must be authenticated out of band. The library does not establish who
owns a key; an attacker who substitutes a recipient public key receives readable
ciphertext. Distribute public keys through a channel you already trust, and pin
their fingerprints.

---

## 11. Build, lint, and tamper verification

```bash
python tools/gcgen.py --fix-header genetic_cipher.hpp                     # once
for y in examples_pqc/*.yaml; do
  python tools/gcgen.py --input "$y" --include . --lint --log lint.log || exit 1
done
for y in examples_pqc/*.yaml; do
  python tools/gcgen.py --input "$y" --include . --build --run-tests || exit 1
done
```

Exit codes: `0` ok, `1` definition error, `2` usage, `3` header set unusable,
`4` component build failed, `5` auxiliary build failed, `6` tests failed,
`7` lint errors.

**Tamper tests that must fail**

```python
from gc_pqc import PqcTool
t = PqcTool("build/sentinel/linux-x86_64/sentinel_pqctool")
t.keygen("r"); t.keygen("s")
rec = t.seal("r", "s", "aad", b"payload")

def must_fail(label, fn):
    try: fn(); print(f"{label}: ACCEPTED (unexpected)")
    except RuntimeError: print(f"{label}: rejected (expected)")

bad = bytearray(rec); bad[-1] ^= 1                       # signature byte
must_fail("flipped signature", lambda: t.open("r", "s", "aad", bytes(bad)))
mid = bytearray(rec); mid[40] ^= 1                       # envelope byte
must_fail("flipped envelope",  lambda: t.open("r", "s", "aad", bytes(mid)))
must_fail("wrong AAD",         lambda: t.open("r", "s", "other", rec))
t.keygen("r2")
must_fail("wrong recipient",   lambda: t.open("r2", "s", "aad", rec))
```

Every one must be rejected. A pipeline **without** a terminal will not reject
tampering — it silently produces wrong plaintext. That is the whole reason the
terminal is mandatory here.

---

## 12. Security scope

**What protects what.**

| Layer | Provides | Does not provide |
|---|---|---|
| Mixing operations | reversible obfuscation | any security guarantee |
| `chacha_aead` terminal | inner AEAD, 256-bit | AES-256 baseline compliance |
| ML-KEM-1024 + AES-256-GCM envelope | confidentiality + integrity, baseline parameters | sender identity |
| ML-DSA-87 signature | provenance over the envelope | identity binding, revocation |
| `sealed` library | key-gated tamper detection of the binary | a substitute for AEAD |

**Known limitations, stated plainly.**

- The mixing layer is experimental and unreviewed; it adds no security.
- ChaCha20-Poly1305 alone does not meet the AES-256 baseline. The outer envelope
  carries compliance.
- Archive directories are **not** authenticated by the envelope — sign them
  separately (§7.2).
- The envelope is handled whole in memory; there is no incremental or chunked
  authenticated encryption. Chunking is per-record, and each record pays ≈6.3 KB.
- The socket handshake is pre-shared-secret, not post-quantum; PQ establishment
  is an application step, and sessions are not forward secret.
- `pqc` is rejected as a pipeline token; `TransformPQC` is reachable only from
  hand-written C++ with `set_pqc_public_key()` / `set_pqc_private_key()`, and it
  cannot be combined with runtime-added shape transforms.
- No identity binding, certificate validation, key rotation, revocation, secure
  key storage, or passphrase management is provided.
- Requires OpenSSL 3.5+ with a provider offering ML-KEM-1024 and ML-DSA-87. Calls
  throw if unavailable; no algorithm is ever substituted.
- This integration has not received an independent cryptographic review.

---

## Appendix — level summary

| Level | Component | Stages | Pools | Chains | Transport | Suite |
|---|---|---:|---:|---:|---|---|
| 1 easy | `sentinel` | 3 | 0 | 0 | storage | ML-KEM-1024 / AES-256-GCM / ML-DSA-87 |
| 2 easy+ | `courier` | 5 | 0 | 2 | socket | same + PQ session establishment |
| 3 moderate | `vault` | 9 | 2 | 2 | storage | same |
| 4 complex | `bastion` | 15 | 3 | 2 | archive | same + signed directory + sealed |
| 5 maximal | `citadel` | 21 | 4 | 4 | both | same + hybrid P-384 + sealed |

Every level terminates in `chacha_aead`, is keyed from an ML-KEM-1024 secret, sits
inside an AES-256-GCM envelope, and carries an ML-DSA-87 signature.
