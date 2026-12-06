# The Keyed Foundations of the Genetic Cipher

## A Book on the Password, the Electronic Password, the PRNG, the Container, and the Hash Extensions

---

## Preface

This book is about the *foundations* of the genetic cipher: the two passwords — the **user password** and the **electronic password** — and how they flow into the cipher's **PRNG**, the cipher's **container**, and the cipher's **extensions**. It is a book about *keying*: how the cipher turns two byte strings into a deterministic stream of randomness, how that stream drives every operation, and how the container is the *substrate* on which the operations act.

The book has three parts. Part One is the **theory**: what the two passwords are, how the electronic password is a *large data set* rather than a short passphrase, how the PRNG's key schedule mixes them, and what the PRNG's *reseed* does for each operation. Part Two is the **keyed data flow**: how the PRNG and the passwords interact — the key material's derivation, the secure hash extensions that concentrate the electronic password's entropy, the per-operation reseed that synchronizes the forward and the inverse, and the practical recipes for applying the hash extensions to the passwords before the cipher consumes them. Part Three is the **container**: what a `container_t` object has access to, what its counts and modes mean, and how its bulk window, position cache, and object directory work.

The book's thesis is that the genetic cipher's *security* rests on three things, in this order:

1. **The electronic password's entropy.** A short user password is a *weak* key; a 1 KiB electronic password is a *strong* one. The cipher's strength is the *electronic password's* strength.
2. **The key schedule's diffusion.** The PRNG's key schedule spreads the two passwords' entropy across thirty-two bytes of key material and twelve bytes of nonce, and the per-operation reseed spreads it across every operation's stream.
3. **The hash extensions' concentration.** The secure hashes (SHA-256, SHA-512, SHA-3, BLAKE2) *concentrate* the passwords' entropy into a fixed-length key material, *bind* the passwords to their roles, and *prevent* cross-role collisions.

The book is written for the engineer who will *build*, *deploy*, and *audit* the cipher. It is *not* a security proof; it is a *description* of the mechanisms and their interactions.

A caution the project repeats: the cipher's operations are reversible data processing, not authenticated encryption. The cipher's `TransformPQC` is the only authenticated operation. The book's *key material* discussion is about *confidentiality*, not *authenticity*; the reader who wants *both* uses `TransformPQC` on top of the keyed pipeline.

---

# Part One — The Theory

## Chapter 1. The Two Passwords

### 1.1 The User Password

The **user password** is the passphrase the user types. It is a `std::string` or a `std::vector<uint8_t>`, typically 8 to 64 bytes. It is *short* because users type it; it is *low-entropy* because users choose it; and it is *memorable* because users need to remember it.

The user password's *entropy* is the number of bits an attacker must guess to find it. For a random 32-character alphanumeric password, the entropy is about 190 bits; for a human-chosen 8-character password, the entropy is about 30 bits. The cipher's key schedule *spreads* whatever entropy the user password has, but it *cannot create* entropy that is not there.

The reader should note the **user password's limit**. A weak user password makes the cipher's *brute-force resistance* weak, regardless of the electronic password's strength — because the attacker who knows the electronic password can guess the user password independently.

### 1.2 The Electronic Password

The **electronic password** is the second key. The cipher's design intends it to be a **large data set** — a 1 KiB buffer, a hardware token's secret, a machine-fingerprint's hash, a public key's fingerprint — rather than a short passphrase. It is *not* typed by the user; it is *provided* by the environment, the hardware, or a second factor.

The electronic password's *entropy* is the data set's *information content*. A 1 KiB buffer of *random* bytes has 8,192 bits of entropy; a 1 KiB buffer of *structured* bytes (a machine fingerprint, a public key) has less, but still *far more* than a typed password. The cipher's key schedule *consumes* the electronic password's entropy as its *primary* key material; the user password is the *secondary* key material.

### 1.3 The Two Passwords' Independence

The two passwords are **independent** inputs to the cipher's key schedule. The user password's bits and the electronic password's bits are *mixed separately* before being *combined*. An attacker who knows one does *not* know the other; an attacker who compromises one factor still must guess the other.

The cipher's key schedule's *diffusion* ensures that the two passwords' bits *interleave*: the resulting key material depends on *every* bit of *both* passwords. A single bit's change in either password changes *many* bits of the key material — the *avalanche* effect.

---

## Chapter 2. The PRNG's Key Schedule

### 2.1 The Key Material

The cipher's PRNG has a **thirty-two-byte key** and a **twelve-byte nonce**. The key is the *primary* key material; the nonce is the *counter-dependent* material. The two together initialize the PRNG's sixteen-word state, which is the *seed* for the cipher's randomness.

The key's *derivation* is:

```text
key_material = 32 zero bytes
for each byte b of the user password:
    key_material[i % 32]      ^= b
    key_material[(i + 7) % 32] += b
    key_material[(i + 13) % 32] = rotl(key_material[(i + 13) % 32], 3) ^ b
for each byte b of the electronic password:
    key_material[i % 32]      ^= b
    key_material[(i + 11) % 32] -= b
    key_material[(i + 19) % 32] = rotr(key_material[(i + 19) % 32], 5) ^ b
for round in 0..10:
    for i in 0..32:
        key_material[i] ^= key_material[(i + 1) % 32]
        key_material[i] = rotl(key_material[i], 3)
        key_material[i] += key_material[(i + 15) % 32]
```

The derivation's *first* loop consumes the user password's bytes; the *second* loop consumes the electronic password's bytes; the *third* loop is the *diffusion* that mixes the two together across the entire key.

### 2.2 The Mixing

The three loops' *effect* is a *diffusion* of the two passwords' bits across the key material. Each byte of the user password affects *three* positions in the key material (via the XOR, the addition, and the rotation); each byte of the electronic password affects *three* positions in the same way. The diffusion loop's ten rounds *spread* the positions' influence across the entire key.

The reader should note the **electronic password's longer input**. A 1 KiB electronic password has 1,024 bytes, each of which affects three positions; the key material's 32 bytes are *saturated* with the electronic password's entropy. The user password's few bytes are *absorbed* into the same 32 bytes, but the *dominant* contribution is the electronic password's.

### 2.3 The Nonce

The nonce is derived from the key material's *first twelve bytes* XOR the *last twelve bytes*:

```text
for i in 0..12:
    nonce[i] = key_material[i] ^ key_material[i + 20]
```

The nonce is the *counter-dependent* part of the state; the key is the *counter-independent* part. The nonce ensures that two different key materials produce two different nonces, so the same plaintext with two different passwords produces two different ciphertexts.

### 2.4 The State's Initialization

The PRNG's state is a sixteen-word (128-byte) array. The first four words are the *ChaCha constants* (`0x61707865`, `0x3320646e`, `0x79622d32`, `0x6b206574`); the next eight words are the key material; the last four words are the counter and the nonce.

The state's *initialization* is the *seed* for the PRNG's block generation. The block generation is a ten-round *ChaCha-like* transformation that produces sixteen 64-bit words per block; the words are the PRNG's output.

### 2.5 The PRNG's Output

The PRNG's *output* is a sequence of 64-bit words, one per `generate_u64` call. The words are *deterministic* given the key and the nonce; the same key and nonce produce the same sequence, regardless of the platform or the compiler.

---

## Chapter 3. The Reseed

### 3.1 The Per-Operation Reseed

The cipher's operations are *independent*: each operation is a *step* in the pipeline, and each operation's PRNG is *reseeded* with a token derived from the operation's *position* in the pipeline. The reseed's *purpose* is to make each operation's PRNG *independent* of the other operations' PRNGs, so the operations' choices are *not* correlated.

The reseed's *token* is the operation's *index* in the pipeline, *mixed* with the base key:

```text
km = base_key
for i in 0..32:
    km[i] ^= token_bytes[i % 8]
    km[i] = rotl(km[i], 3)
    km[i] += (i * 31 + 7) & 0xFF
    km[i] ^= km[(i + 13) % 32]
for round in 0..4:
    for i in 0..32:
        km[i] ^= km[(i + 1) % 32]
        km[i] = rotl(km[i], 5)
        km[i] += km[(i + 11) % 32]
key = km
nonce = km[0..12] ^ km[20..32]
counter = 0
state = initialize_state(key, nonce, counter)
```

The reseed's *four rounds* of diffusion mix the token into the key material. The key and nonce are *derived* from the mixed material; the state is *re-initialized*; the PRNG's counter is *reset* to zero.

### 3.2 The Reseed's Role in Reversibility

The cipher's *reversibility* rests on the reseed's *determinism*: the forward's operation *i* and the inverse's operation *i* reseed with the *same token*, so the two operations see the *same PRNG stream*. The operation's choices — its random draws, its permutations, its masks — are therefore *identical* in the forward and the inverse; the inverse *undoes* the forward exactly.

Without the reseed, the forward's operation *i* and the inverse's operation *i* would see *different* PRNG streams, and the inverse would *not* undo the forward. The reseed is the cipher's *correction*: it *resynchronizes* the PRNG at each operation, so the operations are *independent* and *reversible*.

---

# Part Two — The Keyed Data Flow

## Chapter 4. From the Passwords to the PRNG

### 4.1 The Flow's Diagram

The keyed data flow has *five* stages:

```text
user password ──┐
                ├──► key schedule ──► key + nonce ──► PRNG state ──► keystream
electronic      │
password ───────┘
```

The *user password* and the *electronic password* are the *inputs*. The *key schedule* mixes them into the *key* and the *nonce*. The *key* and *nonce* initialize the *PRNG state*. The PRNG's block generation produces the *keystream* — the sequence of 64-bit words that the operations consume.

The reader should note the **flow's *linearity***. The flow is *linear* from the passwords to the keystream: each stage is a *function* of the previous stage's output, and the *final* output is a *deterministic* function of the *initial* inputs. The linearity is the cipher's *reproducibility*: the same passwords always produce the same keystream.

### 4.2 The Passwords' Sizes

The two passwords have *different* sizes and *different* entropy:

| Password | Typical size | Entropy |
|---|---|---|
| User password | 8–64 bytes | 30–190 bits |
| Electronic password | 1–1024 bytes | 8–8192 bits |

The *electronic password's* size is the *dominant* input to the key schedule. The user password's *small* size is *absorbed* into the key material; the electronic password's *large* size *saturates* the key material many times over.

The reader should note the **sizes' *imbalance***. The key schedule's *first loop* consumes the user password's bytes; the *second* loop consumes the electronic password's bytes. A 1 KiB electronic password contributes *1,024* iterations to the second loop, which is *many more* than the user password's 8–64 iterations. The *diffusion* round *balances* the two loops' contributions, but the electronic password's *saturation* is *built into* the key schedule.

### 4.3 The Key Material's *Derivation*

The key material's derivation is the *first* stage of the flow. It has *three* loops:

- The *user password loop*: XOR, addition, and rotation, one per byte.
- The *electronic password loop*: XOR, subtraction, and rotation, one per byte.
- The *diffusion loop*: XOR, rotation, and addition, ten rounds.

The three loops' *composition* is the key material. The key material's *size* is 32 bytes; its *entropy* is the *sum* of the two passwords' entropy, *bounded* by 32 bytes' worth (256 bits).

The reader should note the **entropy's *bound***. A 1 KiB electronic password has *up to* 8,192 bits of entropy; the key material has *at most* 256 bits. The *truncation* loses *most* of the electronic password's entropy. The reader who wants to *preserve* the entropy uses the *hash extensions* (Chapter 5) to *concentrate* the electronic password's entropy into the key material's size, *binding* the extended value to the password's role.

---

## Chapter 5. The Secure Hash Extensions

### 5.1 The Extensions' *Purpose*

The **secure hash extensions** *extend* the passwords' entropy by applying the *secure hash algorithms* — SHA-256, SHA-512, SHA-3, BLAKE2 — to the passwords *before* the cipher's key schedule consumes them. The extensions' *purpose* is threefold:

1. **Length normalization.** A short user password and a 1 KiB electronic password have *different* lengths; the hash extension *normalizes* them to a *fixed* length (32 bytes for SHA-256, 64 bytes for SHA-512).
2. **Entropy concentration.** A long electronic password's entropy is *concentrated* into the hash's *fixed-length* output; the cipher's key schedule consumes the *concentrated* entropy, not the *raw* bytes.
3. **Domain separation.** The hash extension *includes* the password's *role* in the hash (e.g., `"user"` for the user password, `"electronic"` for the electronic password), so the same password in different roles produces *different* hashes.

The reader should note the **hash extension's *purpose* is *not* to *create* entropy**. The hash *concentrates* the input's entropy; it *cannot* create entropy that is not there. A *short* user password has *low* entropy; the hash *concentrates* the low entropy into 32 bytes, which is *useless* if the input's entropy is *lower* than 32 bytes.

### 5.2 The SHA-256 Extension

The SHA-256 extension *hashes* the password with the *SHA-256 algorithm*:

```text
extended = SHA-256(domain_separator || length_prefix || password)
```

Where `domain_separator` is a *fixed* string (`"user"` or `"electronic"`) and `length_prefix` is the password's *length* encoded as a *fixed-size* integer. The length prefix *prevents* the *extension attack* (where a password `"abc"` and a password `"abcdef"` would hash to the same value if the length were not included).

The reader should note the **length prefix's role**. The length prefix is the *defense* against the *length extension attack*: the attacker who knows `SHA-256("abc")` cannot *extend* it to `SHA-256("abcdef")` without the length prefix. The length prefix *binds* the hash to the *exact* input's length.

### 5.3 The SHA-512 Extension

The SHA-512 extension is the *same* as the SHA-256 extension, but with *SHA-512's* output (64 bytes). The longer output is *useful* for *long* electronic passwords (e.g., 1 KiB), because the *full* entropy is *concentrated* into 64 bytes, which is *more* than the 32-byte key material's need.

The reader should note the **SHA-512's *width*'s advantage**. The SHA-512's 64-byte output is *wider* than the cipher's 32-byte key material, so the *truncation* (to 32 bytes) *loses* entropy. The *full* 64-byte output is *useful* for the cipher's *wide* operations (e.g., the *128-bit* modes), which *consume* 64 bytes of key material.

### 5.4 The SHA-3 Extension

The SHA-3 extension is the *same* as the SHA-256 extension, but with *SHA-3's* *Keccak* construction. The SHA-3's *sponge* construction is *different* from SHA-2's *Merkle–Damgård* construction; the *sponge* is *more* resistant to *length extension* and *more* resistant to *differential* attacks.

The reader should note the **SHA-3's *sponge*'s advantage**. The *sponge* is *not* vulnerable to the *length extension attack*, so the length prefix is *not* strictly necessary. The reader who uses SHA-3 *can* omit the length prefix; the reader who uses SHA-2 *must* include it.

### 5.5 The BLAKE2 Extension

The BLAKE2 extension is the *same* as the SHA-256 extension, but with *BLAKE2b*'s *tweakable* construction. The BLAKE2b's *key* parameter is *optional*; the *extension* uses the *key* parameter to *bind* the hash to the *domain separator*, which is *equivalent* to the length prefix but *more efficient*.

The reader should note the **BLAKE2's *keyed* mode**. The *keyed* mode is the *recommended* mode for *domain-separated* hashes: the *key* is the *domain separator*, the *message* is the password, and the *output* is the hash. The BLAKE2's *keyed* mode is *fast* (no length prefix needed) and *secure* (the key's role is *not* a length prefix).

### 5.6 The Extension's Integration

The hash extensions are *applied* to the passwords *before* the cipher's key schedule:

```cpp
std::vector<uint8_t> user_key = SHA256_Extend("user", user_password);
std::vector<uint8_t> electronic_key = SHA256_Extend("electronic", electronic_password);
cipher.set_password(user_key);
cipher.set_electronic_password(electronic_key);
```

The cipher's key schedule *consumes* the *extended* passwords, which are the hash's *fixed-length* outputs. The extended passwords are *shorter* than the electronic password (32 vs. 1,024 bytes), but they *concentrate* the electronic password's entropy into 32 bytes.

The reader should note the **extension's *loss* of entropy**. The hash's *output* is 32 bytes, which is the *key material's* size. The electronic password's 1 KiB input has *up to* 8,192 bits of entropy; the hash's 32-byte output has *up to* 256 bits. The *truncation* loses *most* of the electronic password's entropy — but the *truncation* is *not* the hash's *purpose*. The hash's purpose is to *bind* the *domain separator* and the *password* to a *fixed-length* value, not to *preserve* the entropy.

The reader who wants to *preserve* the electronic password's entropy uses the *full* 64-byte SHA-512 output, or the *full* 1 KiB electronic password *directly* (without hashing). The reader who wants the *domain separation* uses the hash; the reader who wants the *full* entropy uses the *raw* password.

### 5.7 The Extension's *Practical* Recipe

The reader who wants a *practical* keying recipe for the genetic cipher uses the following:

1. **Prepare the electronic password** as a 1 KiB buffer of *random* bytes, a *hardware token's* secret, or a *machine fingerprint's* hash.
2. **Extend the electronic password** with SHA-512: `electronic_key = SHA-512("electronic-v1" || len(ep) || ep)`.
3. **Extend the user password** with SHA-256: `user_key = SHA-256("user-v1" || len(up) || up)`.
4. **Set the passwords** on the cipher: `cipher.set_password(user_key); cipher.set_electronic_password(electronic_key);`.
5. **Verify the round trip** before encrypting: the cipher's `encrypt` and `decrypt` should reproduce the plaintext exactly.

The recipe's *rationale*: the SHA-512's 64-byte output is the *full* width of the cipher's wide operations; the SHA-256's 32-byte output is the *full* width of the scalar operations. The domain separators (`"electronic-v1"`, `"user-v1"`) *bind* the keys to their *roles* and *versions*; the length prefixes *bind* the keys to the *exact* inputs.

---

## Chapter 6. The Extensions' Interaction with the PRNG

### 6.1 The Extensions' Output's Use

The extensions' output is *fed* to the cipher's `set_password` and `set_electronic_password` methods. The cipher's key schedule *consumes* the extended passwords' bytes as key material. The extended passwords' *length* is *32 bytes* (SHA-256) or *64 bytes* (SHA-512); the key schedule's *first loop* consumes the user password's bytes, and the *second loop* consumes the electronic password's bytes.

The reader should note the **extensions' *role* in the key schedule**. The extensions' output is *not* the PRNG's *seed* directly; it is the *input* to the cipher's key schedule, which *further mixes* the extended passwords. The extensions *concentrate* the passwords' entropy; the key schedule *diffuses* it.

### 6.2 The Extensions' *Domain*'s Separation

The extensions' *domain separator* (`"user"` vs. `"electronic"`) ensures that the *same* password in *different* roles produces *different* hashes. The reader who uses the *same* password for *both* roles gets *different* extended passwords, which means the cipher's key schedule sees *different* inputs for the two roles.

The reader should note the **domain separator's *importance***. The domain separator *prevents* the *cross-role collision*: without it, the user password and the electronic password would be *interchangeable*, which would *weaken* the two-factor design. The separator *binds* the password to its role, so the two-factor design is *preserved*.

### 6.3 The Extensions' *Version*'s Separation

The extensions' *domain separator* *includes* a *version* (e.g., `"user-v1"`). The version *binds* the hash to the *extension's version*, so a *future* version's extension produces a *different* hash for the *same* password. The reader who *upgrades* the extension's version *must* also *re-key* the cipher; the *old* ciphertexts are *not* decryptable with the *new* extension.

The reader should note the **version's *upgrade path***. The version *allows* the extension to *evolve* without *breaking* the existing ciphertexts: a reader who *upgrades* the extension *stores* the *version* with the ciphertext, and the *decryption* uses the *stored* version's extension. The version is the *compatibility's* mechanism.

### 6.4 The PRNG's *Output*'s *Use* by the Extensions

The hash extensions *do not* consume the PRNG's output. The extensions *hash* the passwords; the PRNG's output is *derived* from the extended passwords by the *key schedule*. The flow is:

```text
password ──► extension ──► extended password ──► key schedule ──► PRNG
```

The extension's *position* in the flow is *before* the key schedule. The PRNG's *output* is the *last* stage; the extension's *output* is the *second* stage. The two are *separated* by the key schedule, which is the *diffusion* between the *concentrated* entropy and the *spread* keystream.

The reader should note the **extension's *position*'s *importance***. The extension *must* be *before* the key schedule, because the extension's purpose is to *normalize* the passwords' lengths *before* the key schedule consumes them. An extension *after* the key schedule would *re-hash* the keystream, which is *not* the extension's purpose.

### 6.5 The Extensions' *Cost*

The hash extension's cost is *one* hash per password. For SHA-256, the cost is about *one microsecond* for a 1 KiB input; for SHA-512, about *two microseconds*; for SHA-3, about *three microseconds*; for BLAKE2b, about *half a microsecond*. The extension's cost is *small* compared to the cipher's *operations*' cost (e.g., the exponentiations, the logarithms, the large-container transforms).

The reader should note the **cost's *one-time* nature**. The extension is applied *once* per cipher session — when the passwords are set — not *per operation*. The extension's cost is *amortized* over the entire session, so it is *negligible* for any realistic use.

---

## Chapter 7. The Practical Keying Recipes

### 7.1 The *Standard* Recipe

The *standard* recipe is the one in Chapter 5.7: SHA-512 for the electronic password, SHA-256 for the user password, with domain and length prefixes.

### 7.2 The *Hardware-Token* Recipe

The *hardware-token* recipe uses the token's *secret* as the electronic password:

1. **Read the token's secret** as a 1 KiB buffer. The token's secret is *random* and *unique* to the token.
2. **Extend the token's secret** with SHA-512: `electronic_key = SHA-512("token-v1" || len(secret) || secret)`.
3. **Extend the user password** with SHA-256: `user_key = SHA-256("user-v1" || len(up) || up)`.
4. **Set the passwords** on the cipher.
5. **Verify the round trip** before encrypting.

The recipe's *advantage* is the token's *strong* entropy; its *disadvantage* is the token's *non-portability*.

### 7.3 The *Machine-Fingerprint* Recipe

The *machine-fingerprint* recipe uses a *hash* of the machine's hardware identifiers as the electronic password:

1. **Compute the fingerprint** as `SHA-512(mac_address || cpu_serial || disk_serial || os_version)`.
2. **Extend the fingerprint** with SHA-512: `electronic_key = SHA-512("machine-v1" || len(fingerprint) || fingerprint)`.
3. **Extend the user password** with SHA-256.
4. **Set the passwords** on the cipher.
5. **Verify the round trip** before encrypting.

The recipe's *advantage* is the fingerprint's *stability* for the machine; its *disadvantage* is the fingerprint's *copyability* if the machine's identifiers are known.

### 7.4 The *Public-Key-Fingerprint* Recipe

The *public-key-fingerprint* recipe uses the *hash* of a public key as the electronic password:

1. **Compute the fingerprint** as `SHA-256(public_key)`.
2. **Extend the fingerprint** with SHA-512: `electronic_key = SHA-512("pubkey-v1" || len(fingerprint) || fingerprint)`.
3. **Extend the user password** with SHA-256.
4. **Set the passwords** on the cipher.
5. **Verify the round trip** before encrypting.

The recipe's *advantage* is the fingerprint's *verifiability* by a third party; its *disadvantage* is the fingerprint's *publicity* (the public key is *public*, so the electronic password's *entropy* is *the public key's* entropy, which is *not secret*). The recipe is *not* recommended for *confidentiality*; it is *useful* for *authentication* (the cipher's user knows the key's fingerprint, so the ciphertext is *bound* to the key).

---

## Chapter 8. The Extensions' *Audit*

### 8.1 The Audit's *Purpose*

The key material's *audit* is the *verification* that the extensions and the key schedule *consume* the passwords' entropy *correctly*. The audit's *purpose* is to *detect* weaknesses: a *short* password, a *collision* in the extended passwords, a *weak* PRNG state, or a *bias* in the key material.

### 8.2 The Avalanche's *Measurement*

The avalanche's measurement is:

```text
for each bit position p in the password:
    password_a = password
    password_b = password with bit p flipped
    key_a = key_schedule(extend(password_a))
    key_b = key_schedule(extend(password_b))
    changed_bits = count of bits where key_a differs from key_b
    record changed_bits
average_changed_bits = average of the record
assert average_changed_bits is close to key_bits / 2
```

The measurement's *expected* result is that the average changed bits is *half* the key material's bits, which is the *avalanche effect*'s *ideal*. The measurement's *failure* is a *bias*: the extension or the key schedule *does not* diffuse the password's bits *evenly*.

### 8.3 The Collision's *Check*

The collision's check is:

```text
hashes = set()
for many random passwords:
    key = extend(password)
    if key in hashes:
        report a collision
    hashes.add(key)
assert no collisions in a large sample
```

The collision's *expected* result is that *no* two different passwords produce the *same* extended value, *unless* the passwords are *longer* than the extension's entropy (e.g., a 1 KiB password has *more* entropy than the 64-byte SHA-512 output). The collision's *failure* is a *catastrophic* bug in the extension.

### 8.4 The *Entropy*'s *Measurement*

The entropy's measurement is *empirical*: the reader *measures* the extended passwords' entropy and *compares* it to the passwords' entropy. The measurement's *expected* result is that the extended passwords' entropy is *close* to the *minimum* of the passwords' entropy and the extension's output's *capacity* (e.g., 256 bits for SHA-256, 512 bits for SHA-512).

The measurement's *failure* is a *loss* of entropy: the extended passwords have *less* entropy than expected, which means the extension or the key schedule *collapsed* some of the passwords' entropy.

---

