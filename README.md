# deccoder v2.4.2

中文 | [English](README.en.md)

一个轻量、单文件、跨平台的 C++ 命令行加密工具。加密后生成 `.dec` 文件，文件头部携带可读元信息（备注、源 IP、原始文件名、创建时间等），正文用 ChaCha20 流式加密，并附带防篡改认证。

## 特性

- **交互式向导**：提供 `-W` 模式，全程引导用户输入路径、密码、备注等，无需记忆复杂参数。
- **单文件输出**：一个原文件对应一个 `.dec`，支持目录递归加密。
- **流式处理**：加解密均采用 64 KB 分块流式处理，内存占用恒定，可处理超大文件。
- **实时进度**：打包 / 加密 / 校验 / 解密 / 解包五个阶段均有百分比进度条；输出被重定向到文件或管道时自动降级为每阶段一行的纯文本，不会污染日志。
- **完整性认证**：基于 HMAC-SHA256（Encrypt-then-MAC），任何对密文或头部的篡改、截断都会在解密时被拦截并报错。
- **加密头**：头部用 ChaCha20 加密，密码为空时不加密头部（但保留完整性标记）。
- **可读元数据**：`-R` 无需解密正文即可查看备注、源 IP、原始文件名、加密时间等。
- **真实公网 IP**：加密时自动通过系统 `curl` 获取真实的公网 IP 记录在头部（若无网络将自动降级为局域网 IP，且不会卡住流程）。
- **快速改头**：`-M` 只重写加密头，正文密文原样保留，同时自动重新计算全文件的 MAC 签名，大文件也是秒级完成。
- **落盘后才改名**：所有写操作都是「写入 → fsync → rename → fsync 目录」，进程被强杀或掉电也不会留下「文件名就位、内容半截」的损坏文件。
- **无第三方依赖**：内置 SHA-256、ChaCha20、HMAC-SHA256、Base64、JSON 解析器，不依赖 OpenSSL 或任何外部库。
- **跨平台**：Linux / macOS / Windows 均可编译，只需 C++17 编译器。

## 安全设计

| 环节 | 算法 / 做法 |
|------|------------|
| 密钥派生 | SHA-256 迭代 100 000 次（`password + salt + counter`） |
| 头部加密 | ChaCha20，20 轮，独立 nonce |
| 正文加密 | 可选 **ChaCha20**（20 轮，默认）或 **AES-256-CTR**，密钥均由头部密钥二次派生，各自独立 nonce |
| 文件认证 | HMAC-SHA256 (Encrypt-then-MAC)，覆盖文件头、头部密文与正文密文 |
| 密码校验 | 头部内嵌 `check` 字段（派生密钥的 SHA-256 前缀），用于区分"密码错误"和"文件损坏" |
| 盐 / nonce | 每次加密随机生成（盐 16 字节，nonce 12 字节） |

> ⚠️ **注意**：v2 版本加入了文件完整性（MAC）校验，如果文件在下载或传输过程中损坏、截断，解密时会直接报错，拒绝输出损坏的数据。`-M` 修改头部时，不仅会重新加密头部，还会自动重算全文件 MAC，确保修改后的文件依然合法。本工具定位为个人文件保护，不用于云存储防伪造等场景。

## 文件格式

`.dec` 文件结构（小端序，当前版本 `v2`）：

```
┌──────────────────────────────────────────┐
│ 魔数 "DECF"              (4 字节)         │
│ 格式版本 (v2)            (2 字节)         │
│ 标志位                   (1 字节)         │
│    bit0: 头部已加密                       │
│    bit1: 需要密码                         │
│    bit2: 正文已压缩                       │
│ 正文算法                 (1 字节)         │
│    0: ChaCha20  1: AES-256-CTR            │
│ 头部长度                 (4 字节)         │
│ 保留                     (4 字节)         │
├──────────────────────────────────────────┤
│ 盐 (16 字节)                              │
│ 头部 nonce (12 字节)                      │
│ 迭代次数 (4 字节)                         │
│ 加密后的头部 JSON (变长)                  │
├──────────────────────────────────────────┤
│ 加密后的正文密文 (变长)                   │
├──────────────────────────────────────────┤
│ HMAC-SHA256 完整性签名   (32 字节)        │
└──────────────────────────────────────────┘
```

头部 JSON 包含：`format`、`remarks`、`source_ip`、`original_name`、`original_size`、`original_mtime`、`encrypted_at`、`modified_at`、`cipher`、`kdf`、`body_nonce`、`check`。

## 安装

### 方式一：网页版（零安装）

浏览器直接打开 <https://plz-enter-txt.github.io/deccoder/>，加解密都在本地完成，文件不上传。

### 方式二：一键脚本

**Linux / macOS**

```bash
# 从源码编译并装到 ~/.local/bin（不需要 root）
curl -fsSL https://raw.githubusercontent.com/plz-enter-txt/deccoder/main/install.sh | bash

# 装到 /usr/local/bin（需要 sudo）
./install.sh --system

# 卸载
./install.sh --uninstall
```

**Windows**

从 [Releases](https://github.com/plz-enter-txt/deccoder/releases/latest) 下载 `deccoder-<版本>-windows-x86_64.exe`，和 `install.bat` 放在同一目录，双击运行即可。
脚本会把程序装到 `%LOCALAPPDATA%\Programs\deccoder` 并加入用户 PATH，不需要管理员权限。

### 方式三：预编译包

- **Arch 系**：从 [Releases](https://github.com/plz-enter-txt/deccoder/releases/latest) 下载 `deccoder-<版本>-1-x86_64.pkg.tar.zst`，然后 `sudo pacman -U <文件名>`
- **Windows**：从 [Releases](https://github.com/plz-enter-txt/deccoder/releases/latest) 下载 `deccoder-<版本>-windows-x86_64.exe` 直接运行，或按上面的 `install.bat` 安装

### 方式四：从源码编译

见下方「编译」章节。

> AUR 包（`deccoder`）目前暂未发布——AUR 官方正在临时关闭新账户注册。PKGBUILD 已备在仓库的 `deccoder-aur/` 目录，注册恢复后可直接提交。

## 编译

### 依赖
- C++17 编译器（GCC ≥ 9 / Clang ≥ 7 / MSVC ≥ 2019）
- CMake ≥ 3.16（可选）

### 使用 CMake（推荐）
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j
 
产物位于 `build/deccoder`（Windows 为 `build/deccoder.exe`）。

### 直接编译
g++ -std=c++17 -O2 -Wall -Wextra \
    src/main.cpp src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp \
    -o deccoder
 
#### 交叉编译 Windows 版（在 Linux 上）

不要用本机的 `g++`——它是 Linux 原生编译器，既找不到 Windows 的 `-lws2_32`，产出的也是 ELF 而非 PE 文件。必须用 mingw-w64 工具链：

```bash
# 依赖（Arch）
sudo pacman -S mingw-w64-gcc

# 一键构建（推荐），脚本会顺带校验产物确实是 PE
./scripts/build-win.sh

# 或手动执行
x86_64-w64-mingw32-g++ -std=c++17 -O2 -Wall -Wextra \
    src/main.cpp src/crypto.cpp src/compress.cpp src/json.cpp src/decfile.cpp src/util.cpp \
    -o deccoder.exe -lws2_32 -static
```

`-static` 很重要：把 libgcc / libstdc++ 一并静态链接，否则目标机器会因缺少
`libstdc++-6.dll`、`libgcc_s_seh-1.dll` 而无法启动。

在 Windows 本机上直接用 MinGW 或 MSVC 编译则不需要交叉编译器前缀。

### 安装到 PATH
sudo cp build/deccoder /usr/local/bin/
 
### man page
仓库自带 `deccoder.1`，`cmake --install` 会一并装到 `/usr/share/man/man1/`：
 
```bash
man deccoder
```
 
Windows 没有 man page，用 `deccoder --help` 查看用法。

## 用法
deccoder <操作> [...]
 
| 操作 | 长选项 | 说明 |
|------|--------|------|
| `-W` | `--wizard`      | **交互式加密向导** |
| `-E` | `--encryption`  | 加密文件或目录 |
| `-U` | `--decryption`  | 解密 `.dec` 文件 |
| `-R` | `--readinghead` | 只读取并显示加密头 |
| `-M` | `--modifyhead`  | 修改加密头（不改正文） |
| `-h` | `--help`        | 帮助 |
| `-V` | `--version`     | 版本号 |

每个操作都有自己的子帮助，例如 `deccoder -E -h`。

### 加密向导 `-W` (推荐新手使用)
deccoder -W
 
运行后会进入一问一答模式，避免记错参数：
1. 输入要加密的路径（支持从文件管理器直接拖拽，程序会自动去除路径两端的双引号）。
2. 询问是否设置密码（选 y 则需连续输入两次，防手误）。
3. 输入文件备注（可直接回车留空）。
4. 询问当目标文件已存在时是否强制覆盖。
5. 显示汇总信息，确认无误后开始加密。

### 加密 `-E`

deccoder -E <路径> [密码] [备注] [-f] [-r] [-o <输出>] [--verify] [-c <算法>] [-z [级别]]
 
- `<路径>` 可以是文件或目录，目录会**递归**打包后整体加密。
- 已存在的 `.dec` 文件默认跳过，避免重复加密。
- `<密码>` 与 `<备注>` 均可省略：省略密码表示不设密码（解密时也无需密码），省略备注表示留空。
- `-f, --force` 覆盖已存在的 `.dec` 文件。
- `-r, --remove` 加密成功后删除源文件 / 源目录。
- `-o, --output` 指定输出位置：给已存在的目录或以 `/` 结尾的路径，则写入该目录并保留原文件名；给别的路径则当作完整文件名。加密文件夹时 `-o` 一律视为输出目录。
- `-z, --compress [级别]` 加密前先用 DEFLATE 压缩正文（级别 1-9，默认 6）。只对确实能压小的数据生效——压缩后没省下 8 字节以上就自动放弃，不会让文件反而变大。适合文本、源码、日志、数据库导出等；照片、视频、压缩包本身已经压过，加这个选项基本没收益。
  压缩按 4 MB 分块进行，各块独立压缩，因此**峰值内存与文件大小无关**（300 MB 文件实测峰值 24 MB）。代价是跨块边界的重复串匹配不到，压缩率比整体压缩略低。
- `-c, --cipher` 选择正文加密算法：`chacha20`（默认，软件实现快、无需硬件支持）或 `aes-256-ctr`（有 AES-NI 的机器上更快）。可用短写 `-c aes`。算法编号记录在文件头第 8 字节，解密时自动识别，不需要手动指定。
- `--verify` 写完立即把产物解密一遍与源文件逐字节比对，不一致就删掉产物并报错。耗时约翻倍，但能挡住「程序说成功、磁盘上其实是坏的」这种情况（某些 FUSE / 网络挂载点在覆盖大文件时会出现页级数据混合）。重要文件或不确定的存储建议开启。

# 加密单文件
deccoder -E ./report.docx "mypass" "季度报告"

# 无密码加密整个目录
deccoder -E ./photos "" "家庭相册"

# 强制覆盖
deccoder -E ./a.txt "pw" "示例" -f
 
### 解密 `-U`

deccoder -U <dec文件路径> [密码] [-o <输出>] [-f]
 
- 默认按头部记录的 `original_name` 还原到 `.dec` 文件所在目录。
- `-o, --output` 可指定目标文件或目标目录。
- `-f, --force` 覆盖已存在的目标文件。
- 如果 MAC 校验失败（文件被篡改或损坏），将拒绝解密。

# 解密到原目录
deccoder -U ./report.docx.dec "mypass"

# 解密到指定目录
deccoder -U ./report.docx.dec "mypass" -o ./restored/

# 指定输出文件并覆盖
deccoder -U ./report.docx.dec "mypass" -o ./x.docx -f
 
成功时输出：
 
---------------Decryption complete---------------

Decryption file: ./report.docx.dec decrypted to target file ./report.docx
Encryption Header   : "季度报告"
Encryption Source IP: "112.65.12.34"

------------------------------------------------------
 
### 读头 `-R`

deccoder -R <dec文件路径> [密码] [--json]
 
- 默认输出易读摘要。
- `--json` 输出完整 JSON，便于脚本处理。
- 只解密头部，不触碰正文，速度快。

deccoder -R ./report.docx.dec "mypass"
deccoder -R ./report.docx.dec "mypass" --json
 
### 改头 `-M`

deccoder -M <dec文件路径> [密码] [--remarks <文本>] [-i <IP>] [-e]
 
| 选项 | 说明 |
|------|------|
| `--remarks <文本>` | 直接设置备注 |
| `-i, --ip <地址>`  | 直接设置源 IP |
| `-e, --edit`       | 用 `$VISUAL` / `$EDITOR`（默认 `vi`）打开完整头部 JSON 编辑 |
| 无选项             | 进入交互式修改备注 |

修改仅重写头部，正文密文原样保留，同时系统会自动扫描正文并重新计算全文件 MAC 签名，速度极快。

deccoder -M ./report.docx.dec "mypass" --remarks "已归档"
deccoder -M ./report.docx.dec "mypass" -i 10.0.0.1
deccoder -M ./report.docx.dec "mypass" -e
deccoder -M ./report.docx.dec "mypass"       # 交互式
 
> `format`、`original_name`、`original_size`、`body_nonce` 为保护字段，即使在编辑器里改了也会被强制还原，防止正文无法解密。

## 错误提示

程序根据 `$LANG` / `$LC_ALL` 自动选择中文或英文，下表为中文界面的输出（英文界面见 [README.en.md](README.en.md)）。

| 提示 | 含义 |
|------|------|
| `这不是一个DEC加密文件` | 文件头魔数不是 `DECF` |
| `dec版本大于当前deccoder版本：此版本不支持这个Dec文件` | 文件格式版本比当前程序高 |
| `此文件需要密码` | 文件头标记了需要密码，但未提供 |
| `密码错误` | 密码不对（通过头部 `check` 字段校验） |
| `文件已被篡改或损坏 (MAC 校验失败)` | 文件在传输中被截断、修改，或伪造的密文 |
| `目标已存在` / `目标文件已存在` | 加 `-f` 覆盖 |
| `没有指定操作 (使用 -h 获取帮助)` | 未传入任何操作 |
| `错误: 路径不存在: ...	` |输入的文件或文件夹路径找不到 |
| `拒绝访问 / Permission denied	`  |权限不足（例如无权限写入目标目录，或读取受限文件） |

## 项目结构

 
deccoder/
├── CMakeLists.txt
├── README.md
├── README.en.md
├── install.sh         Linux / macOS 安装脚本
├── install.bat        Windows 安装脚本
├── scripts/
│   └── build-win.sh   交叉编译 Windows 版
├── deploy/            预编译产物（Linux / Windows）
├── web/               浏览器版（零构建静态站点）
└── src/
    ├── main.cpp        入口与子命令
    ├── crypto.h/.cpp   SHA-256、ChaCha20、HMAC-SHA256、Base64、KDF
    ├── json.h/.cpp     极简 JSON 序列化/解析
    ├── decfile.h/.cpp  .dec 文件格式读写、加解密与完整性校验
    └── util.h/.cpp     时间格式化、公网/局域网 IP 探测
 
## 快速自测

# 使用交互向导加密
./build/deccoder -W

# 命令行快捷加密
echo "hello deccoder" > t.txt
./build/deccoder -E t.txt "pw" "测试"           # 生成 t.txt.dec
./build/deccoder -R t.txt.dec "pw"              # 查看头部
./build/deccoder -M t.txt.dec "pw" --remarks "改过的备注"
./build/deccoder -U t.txt.dec "pw" -f           # 还原 t.txt

## 许可证

GNU GPL V3
