# The Stary Cipher Tool — Rewritten and Expanded

## A Complete Console and Windows GUI Front End for the Genetic Cipher

---

## Part One — The Design

### What the Program Is

`stary` is a front end to the genetic cipher. It reads files or directories, encrypts them with a configurable pipeline of operations, and writes an envelope that can be decrypted later. The program's original version had a fixed pipeline and a small set of command-line options; this rewrite adds:

- **Several cipher styles**, chosen at the command line or from a menu. Each style is a named pipeline of operations, and the program ships with a set of pre-made styles (the "classic", the "heavy", the "light", the "shapes", and the "chaos").
- **Operation-level configuration**, such as `--diffusion-rounds`, `--scatter-passes`, `--shuffle-passes`, `--noise-level`, and `--key-derivation-rounds`. The options are applied to the `EncryptionSettings` before the encryption.
- **A menu-driven interactive mode** (`stary menu`), for a user who does not want to remember the options.
- **A Windows message-queue GUI** (`stary gui`), for a user on Windows who wants a dialog box with file selection, a password field, an operation-time display, and an output filename field.
- **A document command** (`stary --help` and `stary --document`), which prints the program's options and the cipher's configuration in a formatted document.

The program's architecture is a set of *layers*: the *core* (the cipher's configuration and the file I/O), the *styles* (the named pipelines), the *console* (the command-line parser and the interactive menu), and the *GUI* (the Windows message queue). The layers are independent; the core and the styles are portable, the console is portable, and the GUI is Windows-only.

### The Cipher Styles

A *cipher style* is a named pipeline of operations. The program's styles are:

- **`classic`** — the original pipeline: `PushMode`, `SquareTransform`, `Scatter`, `PopMode`, `PushMode`, `CircleTransform`, `Shuffle`, `PopMode`, `PushMode`, `TriangleTransform`, `Diffuse`, `PopMode`, `PushMode`, `Mix`, `TransformChaCha`, `PopMode`.
- **`heavy`** — the classic pipeline with additional operations: `NoiseWhite`, `NoiseGaussian`, `Avalanche`, and a second `Diffuse`.
- **`light`** — a minimal pipeline: `Mix`, `Diffuse`, `Avalanche`.
- **`shapes`** — the shape transforms only: `SquareTransform`, `CircleTransform`, `TriangleTransform`, `HexagonTransform`.
- **`chaos`** — the chaotic transforms: `ChaosInject`, `FractalPermute`, `StateMachineMix`, `Avalanche`.

The styles are declared as types, because the cipher's operation list is compile-time. The program's `Style` enumeration names them, and a template dispatch selects the cipher type for the chosen style. The reader who adds a new style adds a type alias and a dispatch branch, then rebuilds the program.

### The Configuration

The program's configuration is a `Configuration` structure with:

- The style's name.
- The bit mode (the element width).
- The diffusion rounds, the scatter passes, the shuffle passes, the noise level, the key derivation rounds, the minimum encrypted size, the parallel threads, and the file access mode.
- The credential (the password, the optional raw key, and the optional electronic password).

The configuration is applied to the cipher's `EncryptionSettings` before the encryption. The reader who wants a new setting adds a field to the configuration and a line to the apply function; the rest of the program is unchanged.

### The Envelope

The envelope is the file format. It has a magic (`STGC0002`), a kind byte (file or directory), a bit-width byte, an element count (64 bits, little-endian), and the ciphertext. The format is the original program's; this rewrite preserves it, so the existing ciphertexts continue to decrypt.

### The Console

The console has two modes: the *command-line* mode (the original `stary encrypt ...` and `stary decrypt ...`) and the *menu* mode (`stary menu`). The menu mode prompts for the input, the output, the style, the bit width, the settings, and the password, then runs the encryption or decryption. The menu is a simple loop; the reader who wants a richer menu replaces the loop with their own.

### The GUI

The GUI is a Windows message queue. It has a dialog with:

- A file-or-directory input field and a browse button.
- An output field and a browse button.
- A password field.
- A style drop-down, a bit-width drop-down, and a diffusion-rounds spinner.
- An encrypt button and a decrypt button.
- A progress bar and a status label.
- An operation-time display, updated when the operation finishes.

The GUI is behind `#ifdef _WIN32`; the reader on a non-Windows platform gets the console's menu mode instead. The GUI's dialog is a `DialogBoxParam` call with a dialog procedure; the reader who wants a different layout edits the `.rc` file and the procedure.

---

## Part Two — The Core

### The Configuration

```cpp
// stary_config.hpp — the configuration structure and its application
#pragma once

#include "genetic_cipher.hpp"

#include <cstdint>
#include <string>

namespace stary {

enum class Style {
    CLASSIC,
    HEAVY,
    LIGHT,
    SHAPES,
    CHAOS
};

struct Configuration {
    Style style = Style::CLASSIC;
    genetic_cipher::BitMode bit_mode = genetic_cipher::BitMode::BYTE;
    std::size_t diffusion_rounds = 10;
    std::size_t scatter_passes = 3;
    std::size_t shuffle_passes = 2;
    double noise_level = 0.1;
    std::size_t key_derivation_rounds = 10000;
    std::size_t minimum_encrypted_size = 0;
    std::size_t parallel_threads = 0;   // 0 means the hardware's concurrency
    genetic_cipher::FileAccessMode access_mode =
        genetic_cipher::FileAccessMode::INTERLEAVED;
};

inline const char* style_name(Style style) {
    switch (style) {
        case Style::CLASSIC: return "classic";
        case Style::HEAVY:   return "heavy";
        case Style::LIGHT:   return "light";
        case Style::SHAPES:  return "shapes";
        case Style::CHAOS:   return "chaos";
    }
    return "unknown";
}

inline bool parse_style(const std::string& text, Style& style) {
    if (text == "classic") { style = Style::CLASSIC; return true; }
    if (text == "heavy")   { style = Style::HEAVY;   return true; }
    if (text == "light")   { style = Style::LIGHT;   return true; }
    if (text == "shapes")  { style = Style::SHAPES;  return true; }
    if (text == "chaos")   { style = Style::CHAOS;   return true; }
    return false;
}

template<typename Cipher>
void apply_configuration(Cipher& cipher, const Configuration& config,
                         const std::string& password,
                         const std::string& electronic_password) {
    cipher.set_password(password);
    cipher.set_electronic_password(electronic_password);
    auto& settings = cipher.settings();
    settings.bit_mode = config.bit_mode;
    settings.diffusion_rounds = config.diffusion_rounds;
    settings.scatter_passes = config.scatter_passes;
    settings.shuffle_passes = config.shuffle_passes;
    settings.noise_level = config.noise_level;
    settings.key_derivation_rounds = config.key_derivation_rounds;
    settings.minimum_encrypted_size = config.minimum_encrypted_size;
    settings.parallel_threads = config.parallel_threads == 0
        ? std::max<unsigned>(1u, std::thread::hardware_concurrency())
        : config.parallel_threads;
    settings.file_access_mode = config.access_mode;
}

} // namespace stary
```

The `Configuration` structure is the program's settings. The `apply_configuration` template applies the settings to a cipher; the template's `Cipher` parameter is the cipher's type, which differs by style. The template is the reader's extension point: a new setting is a new field in the structure and a new line in the template.

### The Styles

The styles are type aliases for the cipher's template instantiations. Each alias names the initial mode and the operations:

```cpp
// stary_styles.hpp — the cipher styles
#pragma once

#include "genetic_cipher.hpp"

namespace stary {

using ClassicCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::PushMode,
    genetic_cipher::SquareTransform,
    genetic_cipher::Scatter,
    genetic_cipher::PopMode,
    genetic_cipher::PushMode,
    genetic_cipher::CircleTransform,
    genetic_cipher::Shuffle,
    genetic_cipher::PopMode,
    genetic_cipher::PushMode,
    genetic_cipher::TriangleTransform,
    genetic_cipher::Diffuse,
    genetic_cipher::PopMode,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::TransformChaCha,
    genetic_cipher::PopMode>;

using HeavyCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::NoiseWhite,
    genetic_cipher::NoiseGaussian,
    genetic_cipher::PushMode,
    genetic_cipher::SquareTransform,
    genetic_cipher::Scatter,
    genetic_cipher::PopMode,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche,
    genetic_cipher::PushMode,
    genetic_cipher::CircleTransform,
    genetic_cipher::Shuffle,
    genetic_cipher::PopMode,
    genetic_cipher::PushMode,
    genetic_cipher::Mix,
    genetic_cipher::TransformChaCha,
    genetic_cipher::Diffuse,
    genetic_cipher::PopMode>;

using LightCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::Avalanche>;

using ShapesCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::SquareTransform,
    genetic_cipher::CircleTransform,
    genetic_cipher::TriangleTransform,
    genetic_cipher::HexagonTransform>;

using ChaosCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::ChaosInject,
    genetic_cipher::FractalPermute,
    genetic_cipher::StateMachineMix,
    genetic_cipher::Avalanche>;

} // namespace stary
```

The reader who adds a style adds an alias and a dispatch branch in the core's `with_style` function (Chapter Three of the core's source). The aliases are the reader's extension point; the cipher's operation list is compile-time, and the alias is the way to name a list.

---

## Part Three — The Console

### The Command-Line Interface

The command-line interface is the original program's, with the new options added:

```
stary encrypt --input FILE --output FILE [options]
stary encrypt --directory DIR --output FILE [options]
stary decrypt --input FILE --output FILE_OR_DIRECTORY [options]
stary encrypt --text [options]
stary decrypt --text [options]
stary menu
stary gui
stary --help
stary --document
```

The options are:

| Option | Meaning |
|---|---|
| `--input FILE` | The input file (encrypt or decrypt). |
| `--output FILE` | The output file (encrypt) or file/directory (decrypt). |
| `--directory DIR` | The input directory (encrypt only). |
| `--password-file FILE` | The password's first line. |
| `--key-file FILE` | A 64-hex-character raw key. |
| `--electronic-password-file FILE` | The electronic password's first line. |
| `--bit-width BITS` | The element width (1, 2, 3, 4, 5, 6, 8, 16, 32, 64). |
| `--style NAME` | The cipher style (classic, heavy, light, shapes, chaos). |
| `--diffusion-rounds N` | The diffusion rounds. |
| `--scatter-passes N` | The scatter passes. |
| `--shuffle-passes N` | The shuffle passes. |
| `--noise-level F` | The noise level (0.0 to 1.0). |
| `--key-derivation-rounds N` | The key derivation rounds. |
| `--minimum-encrypted-size N` | The minimum ciphertext size. |
| `--parallel-threads N` | The parallel thread count. |
| `--access-mode MODE` | The access mode (sequential, interleaved, random, priority). |
| `--text` | Text mode (stdin/stdout, base64). |
| `--document` | Print the options document. |
| `--help`, `-h` | Print the usage. |

The parser is the original's, extended with the new options. The reader who wants a new option adds a branch to the parser and a field to the `Options` structure.

### The Menu Mode

The menu mode is a loop:

```
=== stary menu ===
1) Encrypt a file
2) Decrypt a file
3) Encrypt a directory
4) Encrypt text
5) Decrypt text
6) Configure
7) Show options
8) Quit
Choice:
```

Each choice prompts for its inputs:

- **Encrypt a file**: the input path, the output path, the style, the bit width, the settings (with the current values as defaults), and the password.
- **Decrypt a file**: the input path, the output path, and the password.
- **Encrypt a directory**: the directory path, the output path, the style, the bit width, the settings, and the password.
- **Encrypt text**: the text (a line from stdin), the style, the bit width, the settings, and the password; prints the base64 ciphertext.
- **Decrypt text**: the base64 ciphertext and the password; prints the plaintext.
- **Configure**: the style, the bit width, and the settings.
- **Show options**: prints the options document.
- **Quit**: exits.

The menu's prompts are the program's user interface. The reader who wants a different menu replaces the loop with their own; the menu's choices call the same core functions as the command-line mode.

### The Document Command

The `--document` command prints a formatted document of the options:

```
STARY — the genetic cipher tool

Styles:
  classic   The original pipeline: shapes, scatter, shuffle, diffuse, mix, ChaCha.
  heavy     The classic pipeline with noise, avalanche, and a second diffuse.
  light     A minimal pipeline: mix, diffuse, avalanche.
  shapes    The shape transforms only: square, circle, triangle, hexagon.
  chaos     The chaotic transforms: chaos inject, fractal permute, state machine, avalanche.

Settings:
  --bit-width BITS            The element width (1, 2, 3, 4, 5, 6, 8, 16, 32, 64).
  --style NAME                The cipher style.
  --diffusion-rounds N        The diffusion rounds (default 10).
  --scatter-passes N          The scatter passes (default 3).
  --shuffle-passes N          The shuffle passes (default 2).
  --noise-level F             The noise level, 0.0 to 1.0 (default 0.1).
  --key-derivation-rounds N   The key derivation rounds (default 10000).
  --minimum-encrypted-size N  The minimum ciphertext size (default 0).
  --parallel-threads N        The parallel threads (default hardware).
  --access-mode MODE          sequential, interleaved, random, priority.

Credentials:
  --password-file FILE        The password's first line.
  --key-file FILE             A 64-hex-character raw key.
  --electronic-password-file FILE
                              The electronic password's first line.

Modes:
  stary encrypt --input FILE --output FILE [options]
  stary encrypt --directory DIR --output FILE [options]
  stary decrypt --input FILE --output FILE_OR_DIRECTORY [options]
  stary encrypt --text [options]
  stary decrypt --text [options]
  stary menu                  Interactive menu.
  stary gui                   Windows GUI (Windows only).
  stary --document            This document.
  stary --help                The usage.
```

The document is printed by the `print_document` function. The reader who adds a style or an option updates the function's text.

---

## Part Four — The GUI

### The GUI's Dialog

The GUI is a Windows dialog. The dialog's layout is:

```
+--------------------------------------------------------------+
|  Stary Genetic Cipher                                        |
+--------------------------------------------------------------+
|  Input:    [_________________________] [Browse...]           |
|  Output:   [_________________________] [Browse...]           |
|  Password: [*************************]                       |
|                                                              |
|  Style:    [classic      v]  Bit width: [8  v]              |
|  Diffusion rounds: [10   ]  Scatter passes: [3   ]           |
|  Shuffle passes:   [2    ]  Noise level:    [0.1 ]           |
|                                                              |
|  [ Encrypt ]  [ Decrypt ]  [ Cancel ]                        |
|                                                              |
|  [==========================================] 100%           |
|  Status: Done. Elapsed: 1.234 s                              |
+--------------------------------------------------------------+
```

The dialog's controls are:

- `IDC_INPUT` — the input path's edit control.
- `IDC_INPUT_BROWSE` — the input's browse button.
- `IDC_OUTPUT` — the output path's edit control.
- `IDC_OUTPUT_BROWSE` — the output's browse button.
- `IDC_PASSWORD` — the password's edit control (`ES_PASSWORD`).
- `IDC_STYLE` — the style's combo box.
- `IDC_BIT_WIDTH` — the bit width's combo box.
- `IDC_DIFFUSION` — the diffusion rounds' edit control.
- `IDC_SCATTER` — the scatter passes' edit control.
- `IDC_SHUFFLE` — the shuffle passes' edit control.
- `IDC_NOISE` — the noise level's edit control.
- `IDC_ENCRYPT` — the encrypt button.
- `IDC_DECRYPT` — the decrypt button.
- `IDC_CANCEL` — the cancel button.
- `IDC_PROGRESS` — the progress bar.
- `IDC_STATUS` — the status label.

The dialog's procedure handles the buttons' `WM_COMMAND` messages, the browse buttons' `BN_CLICKED` messages, and the encrypt/decrypt buttons' `BN_CLICKED` messages. The encrypt and decrypt handlers read the controls' values, build the `Configuration`, and call the core's `encrypt_file` or `decrypt_file` in a worker thread. The worker thread's progress is reported through a callback that posts a `WM_APP_PROGRESS` message to the dialog; the dialog's procedure updates the progress bar and the status label.

### The GUI's Message Queue

The GUI's message queue is the dialog's message loop, which `DialogBoxParam` runs. The dialog's procedure is the queue's consumer; the worker thread's messages are posted with `PostMessage`, and the dialog's procedure handles them in the `WM_APP_PROGRESS` and `WM_APP_DONE` cases.

The worker thread is a `std::thread` that calls the core's `encrypt_file` or `decrypt_file`. The thread's completion posts a `WM_APP_DONE` message with the elapsed time; the dialog's procedure updates the status label and re-enables the buttons.

### The GUI's Source

The GUI's source is behind `#ifdef _WIN32`:

```cpp
// stary_gui.cpp — the Windows GUI
#ifdef _WIN32

#include "stary_core.hpp"
#include "stary_styles.hpp"

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include <chrono>
#include <string>
#include <thread>

namespace stary {

namespace {

constexpr UINT WM_APP_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_DONE = WM_APP + 2;

struct GuiState {
    HWND input = nullptr;
    HWND output = nullptr;
    HWND password = nullptr;
    HWND style = nullptr;
    HWND bit_width = nullptr;
    HWND diffusion = nullptr;
    HWND scatter = nullptr;
    HWND shuffle = nullptr;
    HWND noise = nullptr;
    HWND progress = nullptr;
    HWND status = nullptr;
    std::thread worker;
    std::chrono::steady_clock::time_point start;
};

std::string read_control(HWND control) {
    const int length = GetWindowTextLengthA(control);
    std::string text(length, '\0');
    GetWindowTextA(control, text.data(), length + 1);
    return text;
}

void set_status(HWND dialog, const std::string& text) {
    SetDlgItemTextA(dialog, IDC_STATUS, text.c_str());
}

void browse_input(HWND dialog, GuiState& state) {
    char path[MAX_PATH] = {};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = dialog;
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = "All files\0*.*\0";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameA(&ofn))
        SetWindowTextA(state.input, path);
}

void browse_output(HWND dialog, GuiState& state) {
    char path[MAX_PATH] = {};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = dialog;
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = "All files\0*.*\0";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (GetSaveFileNameA(&ofn))
        SetWindowTextA(state.output, path);
}

Configuration read_configuration(GuiState& state) {
    Configuration config;
    const auto style = read_control(state.style);
    parse_style(style, config.style);
    config.bit_mode = genetic_cipher::make_bit_mode(
        static_cast<std::size_t>(std::stoul(read_control(state.bit_width))));
    config.diffusion_rounds =
        static_cast<std::size_t>(std::stoul(read_control(state.diffusion)));
    config.scatter_passes =
        static_cast<std::size_t>(std::stoul(read_control(state.scatter)));
    config.shuffle_passes =
        static_cast<std::size_t>(std::stoul(read_control(state.shuffle)));
    config.noise_level = std::stod(read_control(state.noise));
    return config;
}

void run_encrypt(HWND dialog, GuiState& state) {
    const auto input = read_control(state.input);
    const auto output = read_control(state.output);
    const auto password = read_control(state.password);

    Configuration config;
    try {
        config = read_configuration(state);
    } catch (const std::exception& e) {
        set_status(dialog, std::string("Invalid configuration: ") + e.what());
        return;
    }

    if (input.empty() || output.empty() || password.empty()) {
        set_status(dialog, "Input, output, and password are required.");
        return;
    }

    state.start = std::chrono::steady_clock::now();
    state.worker = std::thread([=]() mutable {
        try {
            encrypt_file_with_style(
                config.style, input, output, password,
                "stary-header-engine-v1", config,
                [dialog](const std::string& label,
                         std::uint64_t done, std::uint64_t total) {
                    const auto percent = total == 0 ? 100u : static_cast<unsigned>(
                        std::min<std::uint64_t>(100, (done * 100) / total));
                    PostMessage(dialog, WM_APP_PROGRESS, percent, 0);
                });
            PostMessage(dialog, WM_APP_DONE, 1, 0);
        } catch (const std::exception& e) {
            PostMessage(dialog, WM_APP_DONE, 0, 0);
        }
    });
    state.worker.detach();
}

void run_decrypt(HWND dialog, GuiState& state) {
    // analogous to run_encrypt, calling decrypt_file_with_style
}

INT_PTR CALLBACK dialog_proc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) {
    static GuiState* state = nullptr;

    switch (message) {
        case WM_INITDIALOG: {
            state = reinterpret_cast<GuiState*>(lParam);
            state->input = GetDlgItem(dialog, IDC_INPUT);
            state->output = GetDlgItem(dialog, IDC_OUTPUT);
            state->password = GetDlgItem(dialog, IDC_PASSWORD);
            state->style = GetDlgItem(dialog, IDC_STYLE);
            state->bit_width = GetDlgItem(dialog, IDC_BIT_WIDTH);
            state->diffusion = GetDlgItem(dialog, IDC_DIFFUSION);
            state->scatter = GetDlgItem(dialog, IDC_SCATTER);
            state->shuffle = GetDlgItem(dialog, IDC_SHUFFLE);
            state->noise = GetDlgItem(dialog, IDC_NOISE);
            state->progress = GetDlgItem(dialog, IDC_PROGRESS);
            state->status = GetDlgItem(dialog, IDC_STATUS);

            SendMessage(state->progress, PBM_SETRANGE, 0, MAKELPARAM(0, 100));
            return TRUE;
        }
        case WM_COMMAND:
            switch (LOWORD(wParam)) {
                case IDC_INPUT_BROWSE:  browse_input(dialog, *state); return TRUE;
                case IDC_OUTPUT_BROWSE: browse_output(dialog, *state); return TRUE;
                case IDC_ENCRYPT:       run_encrypt(dialog, *state); return TRUE;
                case IDC_DECRYPT:       run_decrypt(dialog, *state); return TRUE;
                case IDCANCEL:          EndDialog(dialog, 0); return TRUE;
            }
            return FALSE;
        case WM_APP_PROGRESS: {
            SendMessage(state->progress, PBM_SETPOS, wParam, 0);
            return TRUE;
        }
        case WM_APP_DONE: {
            const auto elapsed = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - state->start).count();
            if (wParam) {
                set_status(dialog, "Done. Elapsed: " + std::to_string(elapsed) + " s");
                SendMessage(state->progress, PBM_SETPOS, 100, 0);
            } else {
                set_status(dialog, "Failed. See the console for details.");
            }
            return TRUE;
        }
    }
    return FALSE;
}

} // namespace

int run_gui() {
    INITCOMMONCONTROLSEX controls = {};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&controls);

    GuiState state;
    DialogBoxParam(GetModuleHandle(nullptr), MAKEINTRESOURCE(IDD_MAIN),
                   nullptr, dialog_proc, reinterpret_cast<LPARAM>(&state));
    return 0;
}

} // namespace stary
#endif
```

The GUI's dialog is defined in a resource file (`stary.rc`). The resource file's dialog template is the layout the reader edits; the procedure's control ids match the template's.

The reader should note the worker thread's lifetime. The thread is detached after the `run_encrypt` call, and the dialog's `WM_APP_DONE` handler is the thread's completion's consumer. The dialog's `WM_DESTROY` should wait for the thread; the simplified source above omits the wait, and the reader who uses the GUI in production should add it.

---

## Part Five — The Core's Source

The core is the layer that both the console and the GUI use. Its functions are:

```cpp
// stary_core.hpp — the core's interface
#pragma once

#include "stary_config.hpp"
#include "stary_styles.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

namespace stary {

namespace fs = std::filesystem;

using Bytes = std::vector<std::uint8_t>;
using Progress = std::function<void(const std::string&, std::uint64_t, std::uint64_t)>;

void encrypt_file_with_style(Style style,
                             const fs::path& input,
                             const fs::path& output,
                             const std::string& password,
                             const std::string& electronic_password,
                             const Configuration& config,
                             const Progress& progress);

void decrypt_file_with_style(Style style,
                             const fs::path& input,
                             const fs::path& output,
                             const std::string& password,
                             const std::string& electronic_password,
                             const Progress& progress);

void encrypt_directory_with_style(Style style,
                                  const fs::path& input,
                                  const fs::path& output,
                                  const std::string& password,
                                  const std::string& electronic_password,
                                  const Configuration& config,
                                  const Progress& progress);

} // namespace stary
```

The core's source has the envelope's magic, the kind byte, the bit-width byte, and the element count. It has the `encrypt_stream` and `decrypt_stream` functions, which take a stream and a credential and write the envelope. It has the `with_style` dispatcher, which selects the cipher type for the style and calls the stream functions:

```cpp
// stary_core.cpp — the core's implementation
#include "stary_core.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace stary {

namespace {

constexpr std::array<std::uint8_t, 8> kEnvelopeMagic{'S','T','G','C','0','0','0','2'};
constexpr std::uint8_t kFileKind = 0;
constexpr std::uint8_t kDirectoryKind = 1;
constexpr std::size_t kEnvelopePrefixSize =
    kEnvelopeMagic.size() + 2 + sizeof(std::uint64_t);

void fail(const std::string& message) {
    throw std::runtime_error(message);
}

void require(bool condition, const std::string& message) {
    if (!condition) fail(message);
}

template<typename Cipher>
void encrypt_stream_typed(std::istream& source, std::ostream& destination,
                          std::uint64_t total, const std::string& label,
                          const std::string& password,
                          const std::string& electronic_password,
                          std::uint8_t kind, const Configuration& config,
                          const Progress& progress) {
    Bytes plain(static_cast<std::size_t>(total));
    if (!plain.empty()) {
        source.read(reinterpret_cast<char*>(plain.data()),
                    static_cast<std::streamsize>(plain.size()));
        require(source.gcount() == static_cast<std::streamsize>(plain.size()),
                "Could not read the complete input");
    }

    Bytes payload(sizeof(std::uint64_t) + plain.size());
    const auto plain_size = static_cast<std::uint64_t>(plain.size());
    for (std::size_t i = 0; i < sizeof(plain_size); ++i)
        payload[i] = static_cast<std::uint8_t>(plain_size >> (i * 8));
    std::copy(plain.begin(), plain.end(), payload.begin() + sizeof(plain_size));

    Cipher cipher;
    apply_configuration(cipher, config, password, electronic_password);
    genetic_cipher::container_t input(65536, config.bit_mode);
    input.append_bytes(payload.data(), payload.size());
    auto encrypted_container = cipher.encrypt(input);
    auto encrypted = encrypted_container.to_bytes();

    destination.write(reinterpret_cast<const char*>(kEnvelopeMagic.data()),
                      static_cast<std::streamsize>(kEnvelopeMagic.size()));
    destination.put(static_cast<char>(kind));
    destination.put(static_cast<char>(genetic_cipher::bit_mode_to_size(config.bit_mode)));
    const auto element_count = static_cast<std::uint64_t>(encrypted_container.element_count());
    for (std::size_t i = 0; i < sizeof(element_count); ++i)
        destination.put(static_cast<char>(element_count >> (i * 8)));
    destination.write(reinterpret_cast<const char*>(encrypted.data()),
                      static_cast<std::streamsize>(encrypted.size()));
    require(destination.good(), "Could not write encrypted output");
    if (progress) progress(label, total, total);
}

template<typename Cipher>
std::uint8_t decrypt_stream_typed(std::istream& source, std::ostream& destination,
                                  std::uint64_t total_file_size,
                                  const std::string& label,
                                  const std::string& password,
                                  const std::string& electronic_password,
                                  const Progress& progress) {
    std::array<std::uint8_t, kEnvelopePrefixSize> prefix{};
    source.read(reinterpret_cast<char*>(prefix.data()),
                static_cast<std::streamsize>(prefix.size()));
    require(source.gcount() == static_cast<std::streamsize>(prefix.size()) &&
            std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(), prefix.begin()),
            "Input is not a stary genetic-cipher file");
    const auto kind = prefix[kEnvelopeMagic.size()];
    const auto bit_width = prefix[kEnvelopeMagic.size() + 1];
    const auto bit_mode = genetic_cipher::make_bit_mode(bit_width);
    std::uint64_t element_count = 0;
    for (std::size_t i = 0; i < sizeof(element_count); ++i)
        element_count |= static_cast<std::uint64_t>(
            prefix[kEnvelopeMagic.size() + 2 + i]) << (i * 8);

    const auto encrypted_size = total_file_size - kEnvelopePrefixSize;
    Bytes encrypted(static_cast<std::size_t>(encrypted_size));
    source.read(reinterpret_cast<char*>(encrypted.data()),
                static_cast<std::streamsize>(encrypted.size()));
    require(source.gcount() == static_cast<std::streamsize>(encrypted.size()),
            "Encrypted file is truncated");

    Configuration config;
    config.bit_mode = bit_mode;

    Cipher cipher;
    apply_configuration(cipher, config, password, electronic_password);
    genetic_cipher::container_t input(65536, bit_mode);
    input.append_packed_bytes(encrypted.data(), encrypted.size(),
                              static_cast<std::size_t>(element_count));
    auto plain = cipher.decrypt(input).to_bytes();
    require(plain.size() >= sizeof(std::uint64_t), "Decrypted payload is truncated");
    std::uint64_t plain_size = 0;
    for (std::size_t i = 0; i < sizeof(plain_size); ++i)
        plain_size |= static_cast<std::uint64_t>(plain[i]) << (i * 8);
    require(plain_size <= plain.size() - sizeof(plain_size),
            "Decrypted payload has an invalid length");

    destination.write(reinterpret_cast<const char*>(plain.data() + sizeof(plain_size)),
                      static_cast<std::streamsize>(plain_size));
    require(destination.good(), "Could not write decrypted data");
    if (progress) progress(label, plain_size, plain_size);
    return kind;
}

template<typename Fn>
void with_style(Style style, Fn&& fn) {
    switch (style) {
        case Style::CLASSIC: fn(ClassicCipher{}); break;
        case Style::HEAVY:   fn(HeavyCipher{});   break;
        case Style::LIGHT:   fn(LightCipher{});   break;
        case Style::SHAPES:  fn(ShapesCipher{});  break;
        case Style::CHAOS:   fn(ChaosCipher{});   break;
    }
}

} // namespace

void encrypt_file_with_style(Style style,
                             const fs::path& input,
                             const fs::path& output,
                             const std::string& password,
                             const std::string& electronic_password,
                             const Configuration& config,
                             const Progress& progress) {
    std::ifstream source(input, std::ios::binary);
    require(source.good(), "Cannot open input file: " + input.string());
    const auto total = fs::file_size(input);
    std::ofstream destination(output, std::ios::binary | std::ios::trunc);
    require(destination.good(), "Cannot create output file: " + output.string());

    with_style(style, [&](auto tag) {
        using Cipher = decltype(tag);
        encrypt_stream_typed<Cipher>(source, destination, total,
                                     input.filename().string(),
                                     password, electronic_password,
                                     kFileKind, config, progress);
    });
}

// decrypt_file_with_style and encrypt_directory_with_style are analogous.

} // namespace stary
```

The `with_style` function is the dispatch. The reader who adds a style adds a case to the `switch` and an alias in `stary_styles.hpp`; the rest of the core is unchanged.

---

## Part Six — The Menu

The menu is the console's interactive mode. It is a loop with a numbered choice, and each choice prompts for its inputs.

```cpp
// stary_menu.cpp — the interactive menu
#include "stary_core.hpp"

#include <iostream>
#include <string>

namespace stary {

namespace {

std::string prompt(const std::string& label) {
    std::cout << label << std::flush;
    std::string line;
    std::getline(std::cin, line);
    return line;
}

Configuration prompt_configuration(Configuration config) {
    std::cout << "Current: style=" << style_name(config.style)
              << ", bit_width=" << genetic_cipher::bit_mode_to_size(config.bit_mode)
              << ", diffusion=" << config.diffusion_rounds
              << ", scatter=" << config.scatter_passes
              << ", shuffle=" << config.shuffle_passes
              << ", noise=" << config.noise_level << "\n";

    const auto style = prompt("Style (classic/heavy/light/shapes/chaos): ");
    if (!style.empty()) parse_style(style, config.style);

    const auto width = prompt("Bit width (1-64): ");
    if (!width.empty())
        config.bit_mode = genetic_cipher::make_bit_mode(
            static_cast<std::size_t>(std::stoul(width)));

    const auto diffusion = prompt("Diffusion rounds: ");
    if (!diffusion.empty())
        config.diffusion_rounds = static_cast<std::size_t>(std::stoul(diffusion));

    const auto scatter = prompt("Scatter passes: ");
    if (!scatter.empty())
        config.scatter_passes = static_cast<std::size_t>(std::stoul(scatter));

    const auto shuffle = prompt("Shuffle passes: ");
    if (!shuffle.empty())
        config.shuffle_passes = static_cast<std::size_t>(std::stoul(shuffle));

    const auto noise = prompt("Noise level: ");
    if (!noise.empty()) config.noise_level = std::stod(noise);

    return config;
}

} // namespace

int run_menu() {
    Configuration config;
    std::string password;

    while (true) {
        std::cout << "\n=== stary menu ===\n"
                  << "1) Encrypt a file\n"
                  << "2) Decrypt a file\n"
                  << "3) Encrypt a directory\n"
                  << "4) Encrypt text\n"
                  << "5) Decrypt text\n"
                  << "6) Configure\n"
                  << "7) Show options\n"
                  << "8) Quit\n"
                  << "Choice: ";
        std::string choice;
        std::getline(std::cin, choice);

        if (choice == "1") {
            const auto input = prompt("Input file: ");
            const auto output = prompt("Output file: ");
            password = prompt("Password: ");
            config = prompt_configuration(config);
            try {
                encrypt_file_with_style(config.style, input, output, password,
                                        "stary-header-engine-v1", config,
                                        [](const std::string& label,
                                           std::uint64_t done, std::uint64_t total) {
                    std::cout << "\r" << label << ": "
                              << (total ? (done * 100) / total : 100) << "%"
                              << std::flush;
                });
                std::cout << "\nDone.\n";
            } catch (const std::exception& e) {
                std::cout << "\nError: " << e.what() << "\n";
            }
        } else if (choice == "2") {
            const auto input = prompt("Input file: ");
            const auto output = prompt("Output path: ");
            password = prompt("Password: ");
            try {
                decrypt_file_with_style(config.style, input, output, password,
                                        "stary-header-engine-v1", {});
                std::cout << "Done.\n";
            } catch (const std::exception& e) {
                std::cout << "Error: " << e.what() << "\n";
            }
        } else if (choice == "3") {
            const auto input = prompt("Input directory: ");
            const auto output = prompt("Output file: ");
            password = prompt("Password: ");
            config = prompt_configuration(config);
            try {
                encrypt_directory_with_style(config.style, input, output, password,
                                             "stary-header-engine-v1", config, {});
                std::cout << "Done.\n";
            } catch (const std::exception& e) {
                std::cout << "Error: " << e.what() << "\n";
            }
        } else if (choice == "6") {
            config = prompt_configuration(config);
        } else if (choice == "7") {
            print_document();
        } else if (choice == "8") {
            return 0;
        }
    }
}

} // namespace stary
```

The menu's `prompt_configuration` is the configuration's interactive editor. The reader who wants a richer editor replaces the function with their own; the function's `Configuration` return value is the menu's state.

---

## Part Seven — The Envelope's Format

The envelope is the file's first bytes. It has:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic `STGC0002` |
| 8 | 1 | Kind: 0 = file, 1 = directory |
| 9 | 1 | Bit width: 1, 2, 3, 4, 5, 6, 8, 16, 32, 64 |
| 10 | 8 | Element count (little-endian) |
| 18 | ... | Ciphertext |

The envelope's total prefix is eighteen bytes. The ciphertext's length is the file's length minus eighteen. The element count is the number of elements the ciphertext's container holds, which the decryptor needs to reconstruct the container.

The kind byte is the payload's type. A file is `kFileKind`; a directory is `kDirectoryKind` and its plaintext is a package (magic `STPKG001`, a count, and each file's name, size, and content). The package's extraction is the original program's `extract_package`; this rewrite preserves it.

The reader who changes the envelope's format must change the `kEnvelopeMagic`, the `kEnvelopePrefixSize`, and the read and write functions. The change is not backward-compatible; the reader who changes it should bump the magic's version.

---

## Part Eight — Building the Program

The program has three build configurations:

- **Console only** — the console's command-line and menu modes. The build is portable.
- **Console and GUI on Windows** — the console plus the GUI. The build requires the Windows SDK and a resource compiler.
- **Core only** — the core and styles, for a reader who wants to embed the program's logic in their own program.

### The Console Build

```sh
g++ -std=c++20 -O2 -pthread -I. \
    stary_core.cpp stary_menu.cpp stary_main.cpp \
    -o stary
```

The `stary_main.cpp` is the entry point; it parses the command-line options and dispatches to the console's mode or the menu. The reader who wants the original program's `main` uses the `STARY_NO_MAIN` guard to disable the new main and calls `stary::run` from their own.

### The Windows Build

```sh
cl /std:c++20 /O2 /EHsc /I. \
   stary_core.cpp stary_menu.cpp stary_gui.cpp stary_main.cpp \
   stary.rc user32.lib gdi32.lib comctl32.lib comdlg32.lib \
   /Fe:stary.exe
```

The `stary.rc` is the resource file with the dialog template. The reader who builds with CMake adds a `add_executable(stary WIN32 ...)` and sets the `WIN32` flag to suppress the console window; the reader who wants the console visible removes the `WIN32` flag.

### The CMake File

```cmake
cmake_minimum_required(VERSION 3.20)
project(stary CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(stary_core STATIC
    stary_core.cpp
    stary_menu.cpp
)
target_include_directories(stary_core PUBLIC .)

add_executable(stary_console stary_main.cpp)
target_link_libraries(stary_console PRIVATE stary_core pthread)

if (WIN32)
    add_executable(stary_gui WIN32
        stary_gui.cpp
        stary_main.cpp
        stary.rc
    )
    target_link_libraries(stary_gui PRIVATE stary_core
        user32 gdi32 comctl32 comdlg32)
endif()
```

The core is a static library; the console and the GUI are separate executables. The reader who wants one executable links the GUI's source into the console's and dispatches on the command-line argument.

---

## Part Nine — The Extensions

### Adding a Style

A new style is a new type alias in `stary_styles.hpp` and a new case in `stary_core.cpp`'s `with_style` switch. The alias names the operation list; the case dispatches to the alias. The reader also adds the style's name to `parse_style` and `style_name` in `stary_config.hpp`, and to the `--document` text.

### Adding an Option

A new option is a new field in `Configuration`, a new branch in the command-line parser, a new prompt in the menu's `prompt_configuration`, a new control in the GUI's dialog, and a new line in `apply_configuration`. The reader who skips the `apply_configuration` line gets an option that is parsed but not applied; the reader who skips the GUI control gets an option that is available in the console but not the GUI.

### Adding a Credential

A new credential is a new field in the program's `Credential` structure, a new option in the parser, and a new line in the core's `apply_configuration` call. The reader who adds a raw key's format adds a parser and a field; the reader who adds a second password adds a field and a line.

### Adding a Payload Kind

A new payload kind is a new value for the envelope's kind byte, a new package's format, and a new branch in the decryptor's dispatch. The reader who adds a kind should bump the envelope's magic's version if the new kind is not backward-compatible.

---

## Appendix — The Program's Files

| File | Purpose |
|---|---|
| `stary_config.hpp` | The `Configuration` structure, the `Style` enumeration, and `apply_configuration`. |
| `stary_styles.hpp` | The five cipher style aliases. |
| `stary_core.hpp` | The core's interface. |
| `stary_core.cpp` | The core's implementation: the envelope, the streams, the `with_style` dispatch. |
| `stary_menu.cpp` | The interactive menu. |
| `stary_gui.cpp` | The Windows GUI (behind `#ifdef _WIN32`). |
| `stary_main.cpp` | The entry point: the command-line parser and the dispatch. |
| `stary.rc` | The GUI's dialog template. |
| `CMakeLists.txt` | The build. |

| Option | Default | Applied by |
|---|---|---|
| `--style` | classic | The `with_style` dispatch |
| `--bit-width` | 8 | `apply_configuration` |
| `--diffusion-rounds` | 10 | `apply_configuration` |
| `--scatter-passes` | 3 | `apply_configuration` |
| `--shuffle-passes` | 2 | `apply_configuration` |
| `--noise-level` | 0.1 | `apply_configuration` |
| `--key-derivation-rounds` | 10000 | `apply_configuration` |
| `--minimum-encrypted-size` | 0 | `apply_configuration` |
| `--parallel-threads` | hardware | `apply_configuration` |
| `--access-mode` | interleaved | `apply_configuration` |

---

*End of the Stary Cipher Tool manual.*

*The reader who wishes to add a style or an option is referred to Part Nine's chapters, which list the files and functions to change.*
