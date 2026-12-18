# deccoder v2.4.2

[中文文档](README.md) | English

A lightweight, single-binary, cross-platform command-line encryption tool written in C++.
It produces `.dec` files whose header carries readable metadata (remarks, source IP, original
filename, creation time, etc.), while the body is streamed through ChaCha20 and protected
against tampering.

## Features

- **Interactive wizard**: the `-W` mode walks you through everything — path, password, remarks — so you never have to remember the argument order.
- **One file in, one file out**: each source file maps to a single `.dec`. Directories are packed and encrypted as a whole.
- **Streaming**: both encryption and decryption process 64 KB chunks, so memory usage stays flat no matter how large the file is.
- **Live progress**: percentage bars for all five phases (pack, encrypt, verify, decrypt, unpack). When stdout is redirected to a file or pipe, output degrades to one plain line per phase instead of flooding logs with `\r`.
- **Integrity authentication**: HMAC-SHA256 (encrypt-then-MAC). Any modification or truncation of the ciphertext or header is detected at decryption time and rejected.
- **Encrypted header**: the header is ChaCha20-encrypted. With an empty password the header is left in the clear, though the integrity tag is still present.
- **Readable metadata**: `-R` shows remarks, source IP, original filename and timestamp without touching the body.
- **Real public IP**: at encryption time the tool asks the system `curl` for your public IP and records it in the header. Offline, it silently falls back to the LAN address and never blocks the operation.
- **Fast header rewrite**: `-M` rewrites only the encrypted header, keeps the ciphertext untouched, and recomputes the whole-file MAC — seconds even on large files.
- **Durable writes**: every write is "write → fsync → rename → fsync directory", so a killed process or power loss never leaves a file with the final name but incomplete contents.
- **No third-party dependencies**: SHA-256, ChaCha20, HMAC-SHA256, Base64 and a JSON parser are all built in. No OpenSSL, no external libraries.
- **Cross-platform**: builds on Linux, macOS and Windows with nothing but a C++17 compiler.

## Security design

| Stage | Algorithm / approach |
|-------|----------------------|
| Key derivation | SHA-256, 100 000 iterations (`password + salt + counter`) |
| Header encryption | ChaCha20, 20 rounds, independent nonce |
| Body encryption | **ChaCha20** (20 rounds, default) or **AES-256-CTR**, selectable; both derive the key again from the header key, each with its own nonce |
| Optional compression | DEFLATE (RFC 1951), applied **before** encryption; built-in, no external dependency |
| File authentication | HMAC-SHA256 (encrypt-then-MAC), covering the preamble, encrypted header and encrypted body |
| Password check | A `check` field in the header (SHA-256 prefix of the derived key) distinguishes a wrong password from a corrupted file |
| Salt / nonce | Randomly generated on every encryption (16-byte salt, 12-byte nonce) |

> ⚠️ **Note**: format v2 adds whole-file integrity (MAC) verification. If a file is corrupted or truncated in transit, decryption fails outright rather than emitting damaged data. `-M` re-encrypts the header *and* recomputes the file-wide MAC, so the edited file stays valid. This tool is aimed at personal file protection, not at anti-forgery scenarios such as untrusted cloud storage.

## File format

`.dec` layout (little-endian, current version `v2`):

```
┌──────────────────────────────────────────┐
│ Magic "DECF"                 (4 bytes)   │
│ Format version (v2)          (2 bytes)   │
│ Flags                        (1 byte)    │
│    bit0: header encrypted                │
│    bit1: password required               │
│    bit2: body compressed                 │
│ Body cipher                  (1 byte)    │
│    0: ChaCha20  1: AES-256-CTR            │
│ Header length                (4 bytes)   │
│ Reserved                     (4 bytes)   │
├──────────────────────────────────────────┤
│ Salt                         (16 bytes)  │
│ Header nonce                 (12 bytes)  │
│ KDF iterations               (4 bytes)   │
│ Encrypted header JSON        (variable)  │
├──────────────────────────────────────────┤
│ Encrypted body               (variable)  │
├──────────────────────────────────────────┤
│ HMAC-SHA256 integrity tag    (32 bytes)  │
└──────────────────────────────────────────┘
```

The header JSON holds `format`, `remarks`, `source_ip`, `original_name`, `original_size`,
`original_mtime`, `encrypted_at`, `modified_at`, `cipher`, `kdf`, `body_nonce` and `check`.

## Installation

### Option 1: Web version (nothing to install)

Open <https://plz-enter-txt.github.io/deccoder/> in your browser. Encryption and decryption
happen entirely on your machine; no file is uploaded.

### Option 2: One-line script

**Linux / macOS**

```bash
# Build from source and install to ~/.local/bin (no root needed)
curl -fsSL https://raw.githubusercontent.com/plz-enter-txt/deccoder/main/install.sh | bash

# Install to /usr/local/bin (requires sudo)
./install.sh --system

# Uninstall
./install.sh --uninstall
```

**Windows**

Download `deccoder-<version>-windows-x86_64.exe` from
[Releases](https://github.com/plz-enter-txt/deccoder/releases/latest),
put it next to `install.bat`, and double-click the batch file. It installs to
`%LOCALAPPDATA%\Programs\deccoder`, adds that directory to your user PATH,
and needs no administrator rights.

### Option 3: Prebuilt packages

- **Arch-based**: grab `deccoder-<version>-1-x86_64.pkg.tar.zst` from [Releases](https://github.com/plz-enter-txt/deccoder/releases/latest) and run `sudo pacman -U <file>`
- **Windows**: download `deccoder-<version>-windows-x86_64.exe` from [Releases](https://github.com/plz-enter-txt/deccoder/releases/latest) and run it, or use `install.bat` as above

### Option 4: Build from source

See the "Building" section below.

> The AUR package (`deccoder`) is not published yet — the AUR is temporarily closing new
> account registrations. The PKGBUILD is ready under `deccoder-aur/` and can be submitted
> once registration reopens.

## Building

### Requirements
- A C++17 compiler (GCC ≥ 9, Clang ≥ 7, or MSVC ≥ 2019)
- CMake ≥ 3.16 (optional)

### With CMake (recommended)

```bash
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j
```

The binary lands in `build/deccoder` (`build/deccoder.exe` on Windows).

### Compiling directly

```bash
g++ -std=c++17 -O2 -Wall -Wextra \
    src/main.cpp src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp \
    -o deccoder
```

#### Cross-compiling for Windows (from Linux)

Do **not** use the host `g++`: it is a Linux native compiler, so it cannot find the
Windows `-lws2_32` import library and would emit an ELF binary rather than a PE.
Use the mingw-w64 toolchain instead:

```bash
# dependency (Arch)
sudo pacman -S mingw-w64-gcc

# one-shot build (recommended); the script also checks the result is really a PE
./scripts/build-win.sh

# or by hand
x86_64-w64-mingw32-g++ -std=c++17 -O2 -Wall -Wextra \
    src/main.cpp src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp \
    -o deccoder.exe -lws2_32 -static
```

`-static` matters: it links libgcc / libstdc++ statically, otherwise the target machine
fails to start with a missing `libstdc++-6.dll` or `libgcc_s_seh-1.dll`.

When building natively on Windows with MinGW or MSVC, drop the cross-compiler prefix.

### Installing to PATH

```bash
sudo cp build/deccoder /usr/local/bin/
```

### man page

The repository ships a `deccoder.1` page, which `cmake --install` places in
`/usr/share/man/man1/`:

```bash
man deccoder
```

There is no man page on Windows; use `deccoder --help` there.

## Usage

```
deccoder <operation> [...]
```

| Operation | Long option | Description |
|-----------|-------------|-------------|
| `-W` | `--wizard`      | **Interactive encryption wizard** |
| `-E` | `--encryption`  | Encrypt a file or directory |
| `-U` | `--decryption`  | Decrypt a `.dec` file |
| `-R` | `--readinghead` | Read and print the encrypted header only |
| `-M` | `--modifyhead`  | Modify the encrypted header (body untouched) |
| `-h` | `--help`        | Help |
| `-V` | `--version`     | Version |

Every operation has its own sub-help, e.g. `deccoder -E -h`. The interface follows `$LANG` / `$LC_ALL`: Chinese in a `zh` locale, English otherwise.

### Encryption wizard `-W` (recommended for newcomers)

```bash
deccoder -W
```

It asks one question at a time so you cannot get the arguments wrong:

1. Path to encrypt (dragging a file from your file manager works — surrounding double quotes are stripped automatically).
2. Whether to set a password (answering `y` asks for it twice, to catch typos).
3. Remarks for the file (press Enter to leave empty).
4. Whether to force-overwrite an existing target.
5. Whether to delete the source after a successful encryption.
6. A summary for confirmation before it starts.

### Encrypting `-E`

```bash
deccoder -E <path> [password] [remarks] [-f] [-r] [-o <output>] [--verify] [-c <cipher>] [-z [level]]
```

- `<path>` may be a file or a directory; a directory is packed recursively and encrypted as a single archive.
- Existing `.dec` files are skipped so nothing gets encrypted twice.
- Both `<password>` and `<remarks>` are optional: no password means no password is needed to decrypt, no remarks means an empty field.
- `-f, --force` overwrites an existing `.dec`.
- `-r, --remove` deletes the source file or directory after a successful encryption.
- `-o, --output` chooses where to write: an existing directory or a path ending in `/` keeps the original name; anything else is taken as the full target filename. For a folder input, `-o` is always treated as a directory.
- `-z, --compress [level]` compresses the body with DEFLATE before encrypting (level 1-9, default 6). Only applied when it genuinely helps — if the stream does not shrink by at least 8 bytes the option is skipped, so the file never gets bigger. Good for text, source, logs, database dumps; photos, video and already-compressed archives gain little.
  Compression runs in 4 MB chunks, each compressed independently, so **peak memory does not grow with file size** (measured: 24 MB peak for a 300 MB file). The trade-off is that repeats spanning a chunk boundary are not matched, so the ratio is slightly below whole-file compression.
- `-c, --cipher` picks the body cipher: `chacha20` (default — fast in software, no hardware support needed) or `aes-256-ctr` (faster on CPUs with AES-NI). Short form `-c aes` works too. The algorithm id is stored in byte 8 of the file header, so decryption detects it automatically.
- `--verify` decrypts the output right after writing and compares it byte-for-byte with the source; on mismatch the output is discarded and an error is reported. Roughly doubles the time, but catches the case where the program reports success while the bytes on disk are wrong (some FUSE / network mounts mix pages when overwriting large files). Recommended for important data or uncertain storage.

```bash
# Encrypt a single file
deccoder -E ./report.docx "mypass" "Q3 report"

# Encrypt a whole directory without a password
deccoder -E ./photos "" "Family album"

# Force overwrite
deccoder -E ./a.txt "pw" "example" -f

# Encrypt and then delete the source
deccoder -E ./secret/ "" "archive" -r
```

### Decrypting `-U`

```bash
deccoder -U <dec-file> [password] [-o <output>] [-f]
```

- By default the file is restored under the `original_name` recorded in the header, next to the `.dec` file.
- `-o, --output` names a target file or directory. For an archive, the contents are unpacked into it.
- `-f, --force` overwrites an existing target.
- If the MAC check fails (tampered or corrupted file), decryption is refused.

```bash
# Restore next to the .dec file
deccoder -U ./report.docx.dec "mypass"

# Restore into a specific directory
deccoder -U ./report.docx.dec "mypass" -o ./restored/

# Name the output file and overwrite
deccoder -U ./report.docx.dec "mypass" -o ./x.docx -f
```

On success it prints:

```
---------------Decryption complete---------------

Decryption file: ./report.docx.dec decrypted to target file ./report.docx
Encryption Header   : "Q3 report"
Encryption Source IP: "112.65.12.34"

------------------------------------------------------
```

### Reading the header `-R`

```bash
deccoder -R <dec-file> [password] [--json]
```

- Prints a human-readable summary by default.
- `--json` emits the full JSON for scripting.
- Only the header is decrypted; the body is never touched, so it is fast.

```bash
deccoder -R ./report.docx.dec "mypass"
deccoder -R ./report.docx.dec "mypass" --json
```

### Modifying the header `-M`

```bash
deccoder -M <dec-file> [password] [--remarks <text>] [-i <ip>] [-e]
```

| Option | Description |
|--------|-------------|
| `--remarks <text>` | Set the remarks directly |
| `-i, --ip <addr>`  | Set the source IP directly |
| `-e, --edit`       | Open the full header JSON in `$VISUAL` / `$EDITOR` (default `vi`) |
| no option          | Prompt interactively for new remarks |

Only the header is rewritten; the ciphertext is copied verbatim, and the whole-file MAC is
recomputed automatically — a fast operation even for large files.

```bash
deccoder -M ./report.docx.dec "mypass" --remarks "archived"
deccoder -M ./report.docx.dec "mypass" -i 10.0.0.1
deccoder -M ./report.docx.dec "mypass" -e
deccoder -M ./report.docx.dec "mypass"       # interactive
```

> `format`, `original_name`, `original_size` and `body_nonce` are protected fields: even if you
> change them in the editor they are forced back, so the body never becomes undecryptable.

## Error messages

| Message | Meaning |
|---------|---------|
| `This is not a DEC encrypted file` | The magic at the start is not `DECF` |
| `The .dec version is newer than this deccoder: this version cannot open it` | The file format is newer than the program |
| `This file requires a password` | The header is flagged as password-protected, none was supplied |
| `Wrong password` | The password is incorrect (checked via the header `check` field) |
| `File has been tampered with or is corrupted (MAC verification failed)` | Truncated, modified, or forged ciphertext |
| `Target file already exists` | Add `-f` to overwrite |
| `No operation specified (use -h for help)` | No operation was given |
| `Error: path does not exist: ...` | The file or directory cannot be found |
| `Permission denied` | Insufficient rights (e.g. no write access to the target directory, or a restricted source file) |

## Project layout

```
deccoder/
├── CMakeLists.txt
├── README.md
├── README.en.md
├── install.sh        Linux / macOS installer
├── install.bat       Windows installer
├── scripts/
│   └── build-win.sh  cross-compile the Windows build
├── deploy/           prebuilt binaries (Linux / Windows)
├── web/              browser version (zero-build static site)
└── src/
    ├── main.cpp        entry point and subcommands
    ├── crypto.h/.cpp   SHA-256, ChaCha20, HMAC-SHA256, Base64, KDF
    ├── json.h/.cpp     minimal JSON serializer/parser
    ├── decfile.h/.cpp  .dec format, encryption/decryption, integrity checks
    └── util.h/.cpp     time formatting, public/LAN IP detection
```

## Quick self-test

```bash
# Interactive wizard
./build/deccoder -W

# Short command-line round trip
echo "hello deccoder" > t.txt
./build/deccoder -E t.txt "pw" "test"          # produces t.txt.dec
./build/deccoder -R t.txt.dec "pw"             # inspect the header
./build/deccoder -M t.txt.dec "pw" --remarks "edited"
./build/deccoder -U t.txt.dec "pw" -f          # restore t.txt
```

## License

GNU GPL v3
