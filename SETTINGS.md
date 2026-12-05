# The Genetic Cipher Production Manual

## Volume IV — The EncryptionSettings Structure

*Being a complete reference to the `EncryptionSettings` structure of the genetic cipher: every field, its type, its default, its legal range, its effect on the ciphertext, and its interaction with the other fields. The first part defines each field in turn. The second part collects the settings into groups and treats their interactions. The third part shows small samples of configuring the structure and reading it back.*

---

## Preface

The `EncryptionSettings` structure is the cipher's control panel. It has thirty-two fields, grouped by function: sizing, parallelism, file access, shape distribution, noise, transforms, and file handling. The reader who leaves the defaults untouched gets a working cipher, but not necessarily the cipher they wanted. The reader who changes a field without understanding it may find the ciphertext is longer than the plaintext, or the round trip fails, or the streaming interface behaves unexpectedly.

This volume defines every field. It does not show full demonstration programs; the reader who wants a program is referred to Volume IV's companion, which the previous volumes describe. The samples at the end are small excerpts — a few lines each — that show how a field is set and read. The reader who builds a program should use these excerpts as a starting point.

A note on defaults. The `EncryptionSettings` constructor sets the fields to the values listed below, with one exception: the `shape_distribution` field is a `DistributionParams` whose constructor sets the coverage and subdivision percentages to one hundred, and the `EncryptionSettings` constructor then overrides them to ninety-five and eighty. The reader who constructs a `DistributionParams` directly and passes it to the settings will find the constructor's values, not the settings' overrides.

---

# Part One — The Definitions

## Chapter I — The Sizing Fields

### `window_size`

**Type:** `size_t`. **Default:** 512. **Legal range:** at least one element, at most the container's element count.

The window size is the width, in elements, of the window the streaming transforms operate on. The shape transforms use it to subdivide the container into squares; the spiral and circle transforms use it to size their rings. A larger window means larger shapes and fewer operations; a smaller window means smaller shapes and more operations.

The default of 512 is a compromise: it is large enough that the shapes are visible, and small enough that a four-kilobyte plaintext has several windows. A window of zero causes a division by zero in some transforms; a window larger than the container causes the transforms to act on the whole container. The reader should choose a window that is a power of two if the transforms' arithmetic is to be efficient.

### `bit_mode`

**Type:** `BitMode` (an enumeration whose underlying type is `uint8_t`). **Default:** `BitMode::BYTE` (eight bits). **Legal range:** one to one hundred and twenty-eight bits.

The bit mode is the width of the elements the container holds. The enumerated values are `BIT_1`, `BIT_2`, `BIT_3`, `NIBBLE` (four), `BIT_5`, `BIT_6`, `BYTE` (eight), `WORD16`, `WORD32`, `WORD64`, and `BLOCK` (one hundred and twenty-eight). The factory `make_bit_mode(bits)` produces a mode for any width in the legal range, and the compile-time spelling `bitmode::size<N>::value` does the same.

The bit mode affects the packing, the arithmetic, and the transforms. A width that divides eight takes the whole-byte shortcut in the packing; a width that does not divides eight takes the bit-walk. A width above sixty-four requires the wide accessors; the scalar accessors throw `std::logic_error`. The reader should choose the mode to fit the transforms they intend to use, and should verify the round trip after changing it.

### `chunk_size`

**Type:** `size_t`. **Default:** 8192. **Legal range:** at least one byte, at most the file's size.

The chunk size is the number of bytes the streaming interface reads from a file in one operation. The header's `get_next_chunks_sequential` and its siblings use it to compute the size of each `FileChunk`. A larger chunk means fewer reads and more memory per read; a smaller chunk means more reads and less memory per read.

The default of 8192 is four times the container's chunk size (4096), which means a container can hold half a stream chunk. A chunk of zero causes the streaming interface to read nothing, and the encryption produces an empty ciphertext. The reader should choose a chunk that is a multiple of the container's chunk size if the streaming interface is to fill the container exactly.

### `stream_buffer_size`

**Type:** `size_t`. **Default:** 1,048,576 (one mebibyte). **Legal range:** at least one byte.

The stream buffer size is the size of the buffer the streaming interface uses to read and write. The header's `m_output_stream` is buffered, and the buffer's size is this field. A larger buffer means fewer system calls and more memory; a smaller buffer means more system calls and less memory.

The default of one mebibyte is large enough that the system calls are amortized, and small enough that the memory's peak is modest. The reader who encrypts very large files will find the buffer's size matters as a performance knob; the ciphertext is the same regardless.

### `container_chunk_size`

**Type:** `size_t`. **Default:** 4096. **Legal range:** at least one byte.

The container chunk size is the size of the initial node the container allocates. The header's `container_t` constructor takes a chunk-size parameter, and this field is passed to it. The node grows on demand, so the chunk size is a hint rather than a limit; a larger chunk means fewer reallocations, and a smaller chunk means less wasted memory for a small container.

The default of 4096 is one page on most systems, which is a natural allocation unit. The reader who encrypts very small plaintexts will find the container is larger than the plaintext, and the extra bytes are zeros.

### `read_buffer_size`

**Type:** `size_t`. **Default:** 65536. **Legal range:** at least one byte.

The read buffer size is the size of the buffer the file-reading code uses. The header's field is a hint to the reading code; the demonstration programs do not consult it, because they read the plaintext into memory directly. The reader who uses the streaming interface will find this field's size matters as a performance knob.

The default of 65536 is sixteen times the container's chunk size, which is a reasonable balance.

### `minimum_encrypted_size`

**Type:** `size_t`. **Default:** 4096. **Legal range:** zero or any positive value.

The minimum encrypted size is the smallest ciphertext the cipher will produce. The header's `encrypt` method pads the ciphertext to at least this size, so that a short plaintext does not produce a short ciphertext that leaks its length. A value of zero disables the padding, and the ciphertext's length is the plaintext's length (or the packed length, at widths that do not divide eight).

The default of 4096 is one page, which is a common minimum for encrypted blobs. The reader who encrypts very small plaintexts will find the padding dominates the ciphertext's length; the reader who encrypts large plaintexts will find the padding is negligible.

---

## Chapter II — The Parallelism Field

### `parallel_threads`

**Type:** `size_t`. **Default:** `std::thread::hardware_concurrency()`. **Legal range:** at least one.

The number of threads the cipher uses for its parallel operations. The header's default is the hardware's concurrency, which is the number of logical cores the operating system reports. A value of one disables parallelism; a value larger than the hardware's concurrency causes oversubscription and is usually slower.

The field is a hint to the parallel transforms — `ParallelScatter`, `ParallelShuffle`, `ParallelDiffuse`. The container's `encrypt` method does not consult it directly; the operations that are parallel read it from the settings. The reader who uses a serial operation list will find the field has no effect.

The default's value is environment-dependent. On a machine with eight logical cores, it is eight; on a machine with two, it is two. The reader who wants a specific value should set it explicitly, because `hardware_concurrency()` may return zero if the concurrency cannot be determined, and a zero is treated as one by some operations.

---

## Chapter III — The File Access Mode

### `file_access_mode`

**Type:** `FileAccessMode` (an enumeration). **Default:** `FileAccessMode::INTERLEAVED`. **Legal range:** the four enumerated values.

The file access mode controls the order in which the streaming interface reads chunks from multiple files. The four values are:

- `SEQUENTIAL` — process files in the order they were added.
- `INTERLEAVED` — round-robin chunk interleaving across the files.
- `RANDOM_CHUNK` — PRNG-determined random chunk order.
- `PRIORITY_BASED` — larger files processed first.

The default of `INTERLEAVED` is a compromise: it reads all files in parallel, which is efficient for a small number of files, and it does not require the files to be sorted by size. The reader who encrypts a single file will find the mode has no effect, because there is only one file. The reader who encrypts many files will find the mode matters for the streaming interface's throughput, not for the ciphertext's content.

The mode does not affect the ciphertext's bytes. The container's packing is deterministic given the plaintext and the settings; the access mode only determines the order in which the plaintext's chunks are read. The reader who compares ciphertexts of the same files in different access modes will find the bytes are identical.

---

## Chapter IV — The Shape Distribution Fields

### `shape_distribution`

**Type:** `DistributionParams`. **Default:** a structure with the fields listed below.

The shape distribution is a nested structure that controls how the shape transforms subdivide the container. Its fields are:

### `shape_distribution.coverage_percentage`

**Type:** `double`. **Default:** 95.0. **Legal range:** 0.0 to 100.0.

The percentage of the container's elements the shape transforms cover. A value of zero means no shape operations; a value of one hundred means every element is covered. The transforms draw a random number for each candidate region and include the region if the number is less than the percentage.

The default of 95 is high enough that almost every region is covered, and low enough that a few regions are not, which makes the ciphertext's structure less predictable. The reader who wants the shape transforms to cover the whole container should set this to one hundred; the reader who wants them to cover nothing should set it to zero.

### `shape_distribution.subdivision_percentage`

**Type:** `double`. **Default:** 80.0. **Legal range:** 0.0 to 100.0.

The percentage of regions that are subdivided into smaller regions. A value of zero means no subdivision; a value of one hundred means every region is subdivided. The transforms use this percentage to select how many of the four quadrants a region's subdivision produces.

The default of 80 is high enough that the subdivision is visible, and low enough that some regions are not subdivided, which makes the sizes vary. The reader who wants uniform sizes should set this to zero; the reader who wants the smallest possible regions should set it to one hundred.

### `shape_distribution.min_subdivision_size`

**Type:** `size_t`. **Default:** 8. **Legal range:** at least two.

The smallest number of elements a region may contain before the subdivision stops. A region smaller than this is not subdivided further, even if the recursion depth allows it. The default of 8 is small enough that the regions are fine-grained, and large enough that the per-region overhead is amortized.

The reader who sets this to a value larger than `max_subdivision_size` will find the transforms throw `std::invalid_argument` at the start of the operation. The reader should choose a value less than or equal to the maximum.

### `shape_distribution.max_subdivision_size`

**Type:** `size_t`. **Default:** 1024. **Legal range:** at least `min_subdivision_size`.

The largest number of elements a region may contain before it is split into pieces. A region larger than this is split into pieces of at most this size, even if the subdivision percentage would not otherwise split it. The default of 1024 is large enough that the pieces are efficient, and small enough that the pieces are not the whole container.

The reader who sets this to a value less than `min_subdivision_size` will find the transforms throw. The reader should choose a value at least equal to the minimum.

### `shape_distribution.recursive_subdivisions`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the subdivision recurses into the smaller regions. A value of true means a subdivided region is itself a candidate for subdivision, up to the recursion depth; a value of false means the subdivision happens only once.

The default of true is what makes the shape transforms fractal-like. The reader who wants a single level of subdivision should set this to false, and should set `recursion_depth` to one.

### `shape_distribution.recursion_depth`

**Type:** `size_t`. **Default:** 3. **Legal range:** zero or any positive value.

The maximum depth of the recursion. A value of zero means no subdivision (the initial region is the only one); a value of three means the initial region can be subdivided three times, producing up to 4^3 = 64 sub-regions.

The default of 3 is a compromise: it is deep enough that the regions are fine-grained, and shallow enough that the recursion does not dominate the operation. The reader who wants very fine regions should increase this; the reader who wants coarse regions should decrease it.

### `enable_3d_shapes`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the shape transforms use three-dimensional regions. A value of true means the transforms may subdivide in depth as well as in width and height; a value of false means the regions are flat.

The default of true is what makes the transforms' shapes rich. The reader who uses a flat grid, such as the `SquareTransform`, will find the field has no effect; the reader who uses a three-dimensional transform will find it controls whether the depth is subdivided.

### `enable_adaptive_shapes`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the shape transforms adapt their parameters to the container's content. A value of true means the transforms may adjust the coverage and subdivision percentages based on the container's entropy; a value of false means the parameters are used as given.

The default of true is what makes the transforms' behaviour content-dependent. The reader who wants the parameters to be used exactly as set should set this to false; the reader who wants the transforms to adapt should leave it true.

---

## Chapter V — The Noise Fields

### `noise_level`

**Type:** `double`. **Default:** 0.1. **Legal range:** 0.0 to 1.0.

The amount of noise the noise operations add. A value of zero means no noise; a value of one means the noise is as large as the element's range. The operations use this level to scale their samples before adding them.

The default of 0.1 is small enough that the noise is subtle, and large enough that it is visible. The reader who wants more noise should increase this; the reader who wants less should decrease it. The reader who sets it to zero should also set the noise enable flags to false, because the operations still consume the generator's stream even when their samples are scaled to zero.

### `enable_adaptive_noise`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the noise operations adapt their level to the container's entropy. A value of true means a well-mixed container receives less noise and a poorly mixed one receives more; a value of false means the level is used as given.

The default of true is what makes the noise content-dependent. The reader who wants the level to be used exactly as set should set this to false.

### `enable_white_noise`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the white-noise operation is enabled. A value of true means the `NoiseWhite` operation is active when it appears in the operation list; a value of false means it is skipped.

The default of true is the baseline. The reader who removes `NoiseWhite` from the operation list will find the field has no effect, because the operation is not present.

### `enable_pink_noise`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the pink-noise operation is enabled. The default of false is because pink noise's spectrum is more expensive to compute than white noise's, and the cipher's default configuration does not include it. The reader who wants pink noise should set this to true and include `NoisePink` in the operation list.

### `enable_brown_noise`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the brown-noise operation is enabled. The default of false is because brown noise's walk is stateful, and the state must be preserved across elements; the cipher's default configuration does not include it. The reader who wants brown noise should set this to true and include `NoiseBrown` in the operation list.

### `enable_gaussian_noise`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the Gaussian-noise operation is enabled. The default of false is because Gaussian noise's Box–Muller transform consumes two uniforms per sample, which doubles the generator's consumption; the cipher's default configuration does not include it. The reader who wants Gaussian noise should set this to true and include `NoiseGaussian` in the operation list.

### `enable_impulse_noise`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the impulse-noise operation is enabled. The default of false is because impulse noise's rare large samples can dominate the element's value; the cipher's default configuration does not include it. The reader who wants impulse noise should set this to true and include `NoiseImpulse` in the operation list.

### `enable_quantum_noise`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the quantum-noise operation is enabled. The default of false is because quantum noise's aggressive reseeding is expensive; the cipher's default configuration does not include it. The reader who wants quantum noise should set this to true and include `NoiseQuantum` in the operation list.

---

## Chapter VI — The Transform Fields

### `scatter_passes`

**Type:** `size_t`. **Default:** 3. **Legal range:** zero or any positive value.

The number of times the scatter operation passes over the container. A value of zero means the operation does not run; a value of three means it runs three times, each with a different generator state.

The default of 3 is enough to mix the elements thoroughly, and small enough that the operation is not the bottleneck. The reader who wants more mixing should increase this; the reader who wants less should decrease it. The reader who sets it to zero should also remove `Scatter` from the operation list, because the operation still consumes the generator's stream even when its pass count is zero.

### `shuffle_passes`

**Type:** `size_t`. **Default:** 2. **Legal range:** zero or any positive value.

The number of times the shuffle operation passes over the container. The semantics are the same as `scatter_passes`, with the shuffle operation in place of the scatter.

The default of 2 is one fewer than the scatter's, because the shuffle's mixing is more aggressive per pass. The reader who wants more mixing should increase this; the reader who wants less should decrease it.

### `diffusion_rounds`

**Type:** `size_t`. **Default:** 10. **Legal range:** zero or any positive value.

The number of diffusion rounds the diffuse operation performs. Each round spreads each element's value into its neighbours, so a larger number means more spreading and a smaller number means less.

The default of 10 is a compromise: it is enough to spread a single element's change across the container, and small enough that the operation is not the bottleneck. The reader who wants more diffusion should increase this; the reader who wants less should decrease it.

### `enable_rotation`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the rotation operation is enabled. A value of true means the `Rotate` operation is active when it appears in the operation list; a value of false means it is skipped.

The default of true is because rotation is a cheap way to mix the elements' positions. The reader who removes `Rotate` from the operation list will find the field has no effect.

### `enable_flip`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the flip operation is enabled. The semantics are the same as `enable_rotation`, with the flip operation in place of the rotation.

The default of true is because flip is a cheap way to reverse the elements' order. The reader who removes `Flip` from the operation list will find the field has no effect.

### `enable_avalanche_boost`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the avalanche operation is boosted. The avalanche operation spreads a single element's change across the whole container; the boost makes the spreading more thorough at the cost of more computation.

The default of true is what makes the cipher's avalanche effect strong. The reader who wants faster encryption should set this to false, at the cost of weaker avalanche.

### `key_derivation_rounds`

**Type:** `size_t`. **Default:** 10000. **Legal range:** at least one.

The number of rounds the key-derivation function performs. A larger number means more computation per password and a stronger key; a smaller number means less computation and a weaker key.

The default of 10000 is a common value for password-based key derivation, chosen to make a brute-force search expensive without making the legitimate user's wait noticeable. The reader who wants stronger key derivation should increase this; the reader who wants faster encryption should decrease it.

---

## Chapter VII — The File Handling Fields

### `preserve_timestamps`

**Type:** `bool`. **Default:** true. **Legal range:** true or false.

Whether the cipher preserves the input files' timestamps in the archive. A value of true means the `FileEntry`'s timestamp is the input file's modification time; a value of false means it is the encryption's time.

The default of true is what makes the archive faithful to the input. The reader who wants the archive to record the encryption's time should set this to false.

### `delete_input_after_encryption`

**Type:** `bool`. **Default:** false. **Legal range:** true or false.

Whether the cipher deletes the input files after encryption. A value of true means the input files are removed once the ciphertext is written; a value of false means they are left in place.

The default of false is safe: a reader who runs the cipher on important files will not lose them if the encryption fails. The reader who wants a one-way operation should set this to true, and should verify the ciphertext before deleting the inputs.

---

# Part Two — The Interactions

## Chapter VIII — The Sizing Fields' Interactions

The sizing fields — `window_size`, `chunk_size`, `stream_buffer_size`, `container_chunk_size`, `read_buffer_size`, `minimum_encrypted_size` — interact in three ways.

First, the chunk size should be a multiple of the container's chunk size if the streaming interface is to fill the container exactly. A chunk of 8192 and a container of 4096 is a good pairing; a chunk of 5000 and a container of 4096 is a poor pairing, because the container will be partially filled on every chunk boundary.

Second, the stream buffer's size should be a multiple of the chunk's size if the buffered writes are to be aligned. A buffer of one mebibyte and a chunk of 8192 is a good pairing; a buffer of 1,000,000 and a chunk of 8192 is a poor pairing, because the buffer's boundary will fall in the middle of a chunk.

Third, the minimum encrypted size should be at least the container's chunk size if the padding is to be a whole number of containers. A minimum of 4096 and a container of 4096 is a good pairing; a minimum of 4000 and a container of 4096 is a poor pairing, because the padding will be 4000 bytes and the container will be 4096, with 96 bytes unused.

## Chapter IX — The Noise Fields' Interactions

The noise fields interact with the operation list. The `enable_*_noise` flags determine whether the corresponding operation is active, but the operation must also be present in the operation list. A reader who sets `enable_pink_noise = true` and does not include `NoisePink` in the list will find the flag has no effect; the operation is not present to be enabled.

The `noise_level` scales every noise operation's sample. A reader who sets the level to zero and leaves the flags true will find the operations still consume the generator's stream, because they draw their samples before scaling them to zero. The reader who wants to skip the noise entirely should set the flags to false, not the level to zero.

The `enable_adaptive_noise` flag makes the operations read the container's entropy. A reader who sets it to true and uses a container whose entropy is already high will find the noise's level is reduced, possibly to zero. The reader who wants the noise's level to be used exactly as set should set the flag to false.

## Chapter X — The Shape Fields' Interactions

The shape fields interact in the subdivision. A region is subdivided if its area exceeds `min_subdivision_size`, if its dimensions allow a split, if `recursive_subdivisions` is true, if its depth is less than `recursion_depth`, and if the subdivision percentage selects it. A reader who sets `recursion_depth` to zero will find no subdivision regardless of the other fields; a reader who sets `min_subdivision_size` to a value larger than the container's area will find no subdivision regardless of the depth.

The `coverage_percentage` and `subdivision_percentage` interact: a reader who sets coverage to zero and subdivision to one hundred will find no operations, because the coverage selects the regions and the subdivision only applies to the selected regions. The reader who wants subdivision without coverage should set coverage to one hundred and subdivision to one hundred.

## Chapter XI — The Transform Fields' Interactions

The transform fields — `scatter_passes`, `shuffle_passes`, `diffusion_rounds`, `enable_rotation`, `enable_flip`, `enable_avalanche_boost` — interact with the operation list in the same way as the noise fields. The pass counts determine how many times the operation runs, but the operation must be present in the list. A reader who sets `scatter_passes = 10` and does not include `Scatter` in the list will find the count has no effect.

The `key_derivation_rounds` is independent of the operation list; it affects the key schedule, which runs before any operation. A reader who increases it will find the encryption's time increases, because the key derivation is repeated for every encryption and decryption.

---

# Part Three — Small Samples

The samples below are excerpts, not full programs. The reader who builds a program should use them as a starting point.

## Sample I — Setting a Field

```cpp
genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::make_bit_mode(13);
settings.minimum_encrypted_size = 0;
settings.noise_level = 0.25;
```

The reader will observe that the settings are set by assignment. The `make_bit_mode` factory is used for widths that are not enumerated; the enumerated values, such as `genetic_cipher::BitMode::BYTE`, may be assigned directly.

## Sample II — Reading a Field

```cpp
const genetic_cipher::EncryptionSettings& s = cipher.settings();
std::cout << "Bit width: " << genetic_cipher::bit_mode_to_size(s.bit_mode) << "\n";
std::cout << "Noise level: " << s.noise_level << "\n";
std::cout << "Diffusion rounds: " << s.diffusion_rounds << "\n";
```

The reader will observe that the `settings()` method returns a const reference, so the fields may be read but not modified through it. To modify a field, the reader must call `settings()` on a non-const cipher, which returns a non-const reference:

```cpp
cipher.settings().bit_mode = genetic_cipher::BitMode::WORD32;
```

## Sample III — Setting the Shape Distribution

```cpp
genetic_cipher::EncryptionSettings settings;
settings.shape_distribution.coverage_percentage = 100.0;
settings.shape_distribution.subdivision_percentage = 100.0;
settings.shape_distribution.min_subdivision_size = 4;
settings.shape_distribution.max_subdivision_size = 256;
settings.shape_distribution.recursive_subdivisions = true;
settings.shape_distribution.recursion_depth = 4;
settings.enable_3d_shapes = false;
settings.enable_adaptive_shapes = false;
```

The reader will observe that the shape distribution's fields are set through the nested `shape_distribution` object. The `enable_3d_shapes` and `enable_adaptive_shapes` fields are on the `EncryptionSettings`, not on the `DistributionParams`, because they control the transforms' use of the distribution rather than the distribution itself.

## Sample IV — Enabling a Noise

```cpp
genetic_cipher::EncryptionSettings settings;
settings.enable_brown_noise = true;
settings.noise_level = 0.05;
settings.enable_adaptive_noise = false;
```

The reader will observe that enabling a noise requires both the flag and the operation's presence in the operation list. The sample sets the flag; the reader's cipher must also include `genetic_cipher::NoiseBrown` in its operation list for the flag to have an effect.

## Sample V — Setting the File Access Mode

```cpp
genetic_cipher::EncryptionSettings settings;
settings.file_access_mode = genetic_cipher::FileAccessMode::PRIORITY_BASED;
settings.chunk_size = 16384;
settings.read_buffer_size = 131072;
```

The reader will observe that the file access mode is set by assigning one of the four enumerated values. The chunk and read-buffer sizes are set to larger values to accommodate the priority-based mode's larger per-file reads.

## Sample VI — The Parallel Threads

```cpp
genetic_cipher::EncryptionSettings settings;
settings.parallel_threads = std::max(1u, std::thread::hardware_concurrency() / 2);
```

The reader will observe that the sample sets the thread count to half the hardware's concurrency, which is a common choice when the cipher is one of several processes on the machine. The default is the full concurrency, which may oversubscribe the machine if other processes are running.

## Sample VII — A Complete Configuration

```cpp
genetic_cipher::EncryptionSettings settings;
settings.bit_mode = genetic_cipher::make_bit_mode(27);
settings.window_size = 256;
settings.minimum_encrypted_size = 4096;
settings.noise_level = 0.15;
settings.enable_white_noise = true;
settings.enable_gaussian_noise = true;
settings.enable_brown_noise = true;
settings.enable_adaptive_noise = false;
settings.scatter_passes = 4;
settings.shuffle_passes = 3;
settings.diffusion_rounds = 16;
settings.key_derivation_rounds = 20000;
settings.shape_distribution.coverage_percentage = 100.0;
settings.shape_distribution.subdivision_percentage = 75.0;
settings.shape_distribution.recursion_depth = 4;
settings.file_access_mode = genetic_cipher::FileAccessMode::PRIORITY_BASED;
settings.parallel_threads = 4;
```

The reader will observe that the sample sets a width of twenty-seven bits, a window of two hundred and fifty-six elements, a minimum ciphertext of four kilobytes, three noises enabled with a level of 0.15, a stronger transform set than the default, a stronger key derivation, and a coverage of one hundred percent. The sample is a reasonable starting point for a production configuration, though the reader should verify the round trip after changing the width and the noise set.

## Sample VIII — Reading the Defaults

```cpp
const genetic_cipher::EncryptionSettings defaults;
std::cout << "Default window: " << defaults.window_size << "\n";
std::cout << "Default chunk: " << defaults.chunk_size << "\n";
std::cout << "Default noise: " << defaults.noise_level << "\n";
std::cout << "Default diffusion: " << defaults.diffusion_rounds << "\n";
```

The reader will observe that a default-constructed `EncryptionSettings` has the values listed in Part One. The `shape_distribution`'s coverage and subdivision percentages are the `EncryptionSettings` constructor's overrides (ninety-five and eighty), not the `DistributionParams` constructor's values (one hundred and one hundred).

---

## Appendix — The Fields at a Glance

| Field | Type | Default | Range | Group |
|---|---|---|---|---|
| `window_size` | `size_t` | 512 | ≥1 | Sizing |
| `bit_mode` | `BitMode` | `BYTE` | 1–128 bits | Sizing |
| `chunk_size` | `size_t` | 8192 | ≥1 | Sizing |
| `stream_buffer_size` | `size_t` | 1 MiB | ≥1 | Sizing |
| `container_chunk_size` | `size_t` | 4096 | ≥1 | Sizing |
| `read_buffer_size` | `size_t` | 65536 | ≥1 | Sizing |
| `minimum_encrypted_size` | `size_t` | 4096 | ≥0 | Sizing |
| `parallel_threads` | `size_t` | hardware | ≥1 | Parallelism |
| `file_access_mode` | `FileAccessMode` | `INTERLEAVED` | 4 values | File access |
| `shape_distribution.coverage_percentage` | `double` | 95.0 | 0–100 | Shape |
| `shape_distribution.subdivision_percentage` | `double` | 80.0 | 0–100 | Shape |
| `shape_distribution.min_subdivision_size` | `size_t` | 8 | ≥2 | Shape |
| `shape_distribution.max_subdivision_size` | `size_t` | 1024 | ≥min | Shape |
| `shape_distribution.recursive_subdivisions` | `bool` | true | — | Shape |
| `shape_distribution.recursion_depth` | `size_t` | 3 | ≥0 | Shape |
| `enable_3d_shapes` | `bool` | true | — | Shape |
| `enable_adaptive_shapes` | `bool` | true | — | Shape |
| `noise_level` | `double` | 0.1 | 0–1 | Noise |
| `enable_adaptive_noise` | `bool` | true | — | Noise |
| `enable_white_noise` | `bool` | true | — | Noise |
| `enable_pink_noise` | `bool` | false | — | Noise |
| `enable_brown_noise` | `bool` | false | — | Noise |
| `enable_gaussian_noise` | `bool` | false | — | Noise |
| `enable_impulse_noise` | `bool` | false | — | Noise |
| `enable_quantum_noise` | `bool` | false | — | Noise |
| `scatter_passes` | `size_t` | 3 | ≥0 | Transforms |
| `shuffle_passes` | `size_t` | 2 | ≥0 | Transforms |
| `diffusion_rounds` | `size_t` | 10 | ≥0 | Transforms |
| `enable_rotation` | `bool` | true | — | Transforms |
| `enable_flip` | `bool` | true | — | Transforms |
| `enable_avalanche_boost` | `bool` | true | — | Transforms |
| `key_derivation_rounds` | `size_t` | 10000 | ≥1 | Transforms |
| `preserve_timestamps` | `bool` | true | — | File handling |
| `delete_input_after_encryption` | `bool` | false | — | File handling |

---

*End of Volume IV.*

*Volume V, treating the `DistributionParams` structure and its effect on each shape transform, is in preparation.*
