[简体中文](README.md) | [English](README.en.md)

<div align="center">

<img src="docs/icon-rounded.png" alt="NekoKEM 项目图标" width="128">

# NekoKEM

**后量子混合加密的跨平台文件加密工具**

X448 + ML-KEM-1024 混合密钥封装 · Ed448 + ML-DSA-87 双重签名 · Android / Windows / macOS / Linux

[![Release](https://img.shields.io/github/v/release/Shixiaoshi0417/NekoKEM?style=flat-square&label=release&color=1f2328)](https://github.com/Shixiaoshi0417/NekoKEM/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Shixiaoshi0417/NekoKEM/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Shixiaoshi0417/NekoKEM/actions/workflows/ci.yml)
[![Downloads](https://img.shields.io/github/downloads/Shixiaoshi0417/NekoKEM/total?style=flat-square&label=downloads&color=1f2328)](https://github.com/Shixiaoshi0417/NekoKEM/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-1f2328?style=flat-square)](LICENSE)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-4.1.1-1f2328?style=flat-square)](https://openssl-library.org/)
[![Platforms](https://img.shields.io/badge/platforms-Android%20%C2%B7%20iOS%20%C2%B7%20Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-1f2328?style=flat-square)](#下载)

[下载](#下载) · [快速开始](#快速开始) · [密码学设计](#密码学设计) · [安全边界](#安全边界) · [v6.1.0 更新说明](release/v6.0.0.md)

</div>

> [!WARNING]
> NekoKEM 是用于学习 OpenSSL EVP API 的实验性项目，**没有经过安全审计，不应被视为生产级软件，也不应用来保护重要或敏感数据。**

## 亮点

<table>
<tr>
<td width="33%" valign="top">

**后量子混合加密**<br>
每位接收方一份 X448 + ML-KEM-1024 封装，HKDF-SHA512 派生密钥，AES-256-GCM 按 64 KiB 分块流式加密。

</td>
<td width="33%" valign="top">

**默认附带发送方签名**<br>
NKEM v5 用 Ed448 + ML-DSA-87 签名，解密时由 Core 验签并显示签名者指纹，可只接受可信签名者。

</td>
<td width="33%" valign="top">

**多人加密**<br>
一个文件最多加密给 64 位接收方，文件数据只加密一次，每位接收方用自己的私钥解开。

</td>
</tr>
<tr>
<td width="33%" valign="top">

**带密钥承诺的私钥**<br>
NKPR v3 用 Argon2id 保护私钥，一个私钥文件只能被一个口令打开；明文私钥不落盘。

</td>
<td width="33%" valign="top">

**公钥通讯录**<br>
保存联系人公钥和备注，核对完整指纹或扫描指纹二维码；每次加密前由 Core 重新校验指纹。

</td>
<td width="33%" valign="top">

**全平台原生界面**<br>
Android（MIUIX / Material 3 Expressive）、Windows 与 Linux（Compose）、macOS（SwiftUI）和 CLI，五种界面语言。

</td>
</tr>
</table>

## 截图

<p align="center">
  <img src="docs/screenshots/android-files.png" alt="Android 文件加解密" width="22%">
  <img src="docs/screenshots/android-keys.png" alt="Android 密钥管理" width="22%">
  <img src="docs/screenshots/android-contacts.png" alt="Android 公钥通讯录" width="22%">
  <img src="docs/screenshots/android-settings.png" alt="Android 设置" width="22%">
</p>
<p align="center"><sub>Android · MIUIX 风格 · 深色模式</sub></p>

<p align="center">
  <img src="docs/screenshots/linux-files.png" alt="Linux 桌面 GUI" width="49%">
  <img src="docs/screenshots/macos-files.png" alt="macOS GUI" width="49%">
</p>
<p align="center"><sub>左：Windows / Linux（Compose Multiplatform）· 右：macOS（SwiftUI）</sub></p>

## 下载

当前版本为 **v6.1.0**，全部安装包见 [GitHub Release](https://github.com/Shixiaoshi0417/NekoKEM/releases/tag/v6.1.0)，版本变化见下文 [发布版本 v6.1.0](#发布版本-v610)。

| 平台与架构 | CLI / Android | GUI |
|---|---|---|
| Android 8.0+ ARM64 | [APK](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/app-release.apk) | APK 内置界面 |
| Windows 10/11 x64 | [CLI ZIP](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-windows-x86_64.zip) | [MSI](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-Windows-GUI.msi) · [EXE](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-Windows-GUI.exe) · [ZIP](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-Windows-GUI.zip) |
| macOS Apple Silicon arm64 | [CLI TAR.GZ](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-macos-arm64.tar.gz) | [GUI ZIP](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-macos-arm64-GUI.zip) · [DMG](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-macos-arm64-GUI.dmg) |
| iOS / iPadOS 16+ arm64 | — | [IPA（未签名）](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-iOS-arm64-unsigned.ipa) |
| Linux x86_64 | [静态 CLI](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64.tar.gz) | [DEB](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64-GUI.deb) · [RPM](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64-GUI.rpm) · [便携包](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64-GUI.tar.gz) · [AppImage](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64-GUI.AppImage) · [Flatpak](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-x86_64-GUI.flatpak) |
| Linux ARM64 / aarch64 | [静态 CLI](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64.tar.gz) | [DEB](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64-GUI.deb) · [RPM](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64-GUI.rpm) · [便携包](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64-GUI.tar.gz) · [AppImage](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64-GUI.AppImage) · [Flatpak](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/NekoKEM-linux-aarch64-GUI.flatpak) |

下载后先用 [SHA256SUMS.txt](https://github.com/Shixiaoshi0417/NekoKEM/releases/download/v6.1.0/SHA256SUMS.txt) 校验对应归档，再校验包内文件。Linux GUI 需要 glibc 2.39+，DEB/RPM 依赖 Noto Sans CJK 字体和 `curl`；macOS GUI 需要 macOS 13 或更新版本，CLI 的部署目标为 11.0。安装步骤与签名限制见下文各平台说明。

v4.1.0 之后发布的版本，每个附件还带有 GitHub 构建来源证明，可用 GitHub CLI 确认文件由本仓库 `main` 分支上的 Release 工作流构建（把文件名换成实际下载的附件）：

```sh
gh attestation verify NekoKEM-linux-x86_64.tar.gz --repo Shixiaoshi0417/NekoKEM \
  --signer-workflow Shixiaoshi0417/NekoKEM/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

## 快速开始

| 平台 | 安装方式 |
|---|---|
| Android | 下载 APK 直接安装；v3.2.0 及之后的版本可以覆盖升级 |
| Windows | 运行 EXE 安装程序或 MSI；CLI ZIP 解压即用，详见 [Windows CLI 与 GUI](#windows-cli-与-gui) |
| macOS | 打开 DMG 或解压 GUI ZIP；包只有 ad-hoc 签名，详见 [macOS Apple Silicon CLI 与 GUI](#macos-apple-silicon-cli-与-gui) |
| Debian / Ubuntu | `sudo apt install ./NekoKEM-linux-x86_64-GUI.deb` |
| Fedora | `sudo dnf install ./NekoKEM-linux-x86_64-GUI.rpm` |
| Arch Linux | 在 `linux/arch` 中 `makepkg -si`，见 [Arch Linux](#arch-linux) |
| Flatpak | `flatpak install --user ./NekoKEM-linux-x86_64-GUI.flatpak`，见 [Flatpak](#flatpak) |
| AppImage | `chmod +x` 后直接运行，见 [AppImage](#appimage) |
| Linux CLI | 安装脚本自动校验下载，见 [Linux CLI 安装](#linux-cli-安装) |

ARM64 设备把文件名中的 `x86_64` 换成 `aarch64`。CLI 三步完成生成密钥、加密和解密：下例把文件同时加密给自己（`keys/public.key`）和 Bob 的公钥，默认用自己的私钥签名，再用自己的私钥解开：

```sh
nekokem keygen
nekokem encrypt hybrid report.pdf report.pdf.nkem keys/public.key bob.key
nekokem decrypt hybrid report.pdf.nkem decrypted.pdf keys/private.key.enc
```

交互菜单、全部参数和目录约定见 [默认交互模式](#默认交互模式) 与 [参数化命令](#参数化命令)。

## 密码学设计

默认写出带发送方签名的 NKEM v5 文件容器（1 至 64 位接收方）；选择不签名时写出 NKEM v3（单接收方）或 NKEM v4（多接收方）Hybrid 文件容器。所有平台的解密都会自动识别 v3、v4 与 v5。

| 模式 | 密钥建立 | KDF | 文件加密 | 容器 |
|---|---|---|---|---|
| v5 签名（默认） | 每位接收方 X448 + ML-KEM-1024 | HKDF-SHA512 | 同 v4，另加加密的 Ed448 + ML-DSA-87 发送方签名 | version 5 / algorithm id 5 |
| v3 hybrid（不签名，单接收方） | X448 + ML-KEM-1024 | HKDF-SHA512 | AES-256-GCM | version 3 / algorithm id 3 |
| v4 多人（不签名） | 每位接收方 X448 + ML-KEM-1024 | HKDF-SHA512 | AES-256-GCM 包装文件密钥与加密数据，HMAC-SHA512 头部 MAC | version 4 / algorithm id 4 |

本项目不自行实现任何密码算法，也不依赖 liboqs，全部算法来自 OpenSSL EVP。格式规范见 [NKEM v5](docs/NKEM-v5.md)、[NKEM v4](docs/NKEM-v4.md)、[NKEM v3](docs/NKEM-v3.md) 和 [密钥承诺](docs/key-commitment.md)。

## 文档导航

| 主题 | 章节 |
|---|---|
| 使用 | [多人加密](#多人加密) · [语言设置](#语言设置) · [默认交互模式](#默认交互模式) · [参数化命令](#参数化命令) · [检查更新](#检查更新) · [指纹二维码](#指纹二维码) |
| 平台 | [Android 公钥通讯录](#android-公钥通讯录) · [桌面 GUI 公钥通讯录](#桌面-gui-公钥通讯录) · [Windows](#windows-cli-与-gui) · [macOS](#macos-apple-silicon-cli-与-gui) · [iOS](#ios-无签名-ipa) · [Linux GUI](#linux-gui) · [Linux CLI](#linux-cli-安装) |
| 格式 | [NKPR 私钥](#nkpr-加密私钥格式) · [NKEM v3](#nkem-v3-hybrid-文件格式) · [NKEM v4](#nkem-v4-多接收方文件格式) · [NKEM v5](#nkem-v5-签名文件格式) |
| 安全 | [安全实现说明](#安全实现说明) · [安全边界](#安全边界) · [漏洞报告](#安全声明与漏洞报告) |
| 开发 | [安装依赖](#安装依赖) · [编译](#编译) · [自动测试](#自动测试) · [AFL++ fuzzing](#afl-fuzzing) · [性能测量](#性能测量) |

## 发布版本 v6.1.0

Android 和各平台 CLI/GUI 统一为 `6.1.0`，Core 仍为 `6.0`，NKEM、NKPR 文件格式与密码参数不变：

- 新增 iOS / iPadOS 无签名 IPA（iOS 16 起），与 macOS GUI 共用 SwiftUI 界面，布局与 Android 一致，需要用自签工具安装。
- 平板与 iPad 适配：宽屏改为侧边导航，内容居中限宽，通讯录分两栏。
- Android MIUIX 风格加入液态玻璃：磨砂标题栏、玻璃侧栏与添加按钮，Android 12 起弹窗模糊背后页面。
- Android Material 3 风格可选主题色（默认蓝色），Android 12 起可选动态颜色，默认关闭。
- 各端文件页只显示文件名或「尚未选择文件」，未选择时加密和解密按钮同为灰色。

**5.2.0 及更早版本打不开 6.0.0 起使用的 NKPR v3 私钥**：要把私钥交给旧版本，请先用「导出给 5.2 及更早版本的私钥」（CLI 为 `export-legacy-private-key`）导出副本。从 5.2.0 升级后第一次解锁会把本机私钥改写为 NKPR v3，回退前也要先这样导出。NKEM 文件不受影响，6.x 与 5.2.0 可以互相解密对方的文件。**4.x 及更早版本无法读取 NKEM v5、NKPR v2/v3 和四段式公钥**，给旧版接收方发送文件时请开启不签名加密并使用旧版公钥。完整双语说明见 [v6.1.0](release/v6.1.0.md)、[v6.0.0](release/v6.0.0.md) 和 [GitHub Release](https://github.com/Shixiaoshi0417/NekoKEM/releases/tag/v6.1.0)。

Android v6.1.0 沿用 v3.2.0/v3.3.0 签名，可直接覆盖升级；建议先备份公钥、加密 NKPR 私钥和私钥密码，升级密钥前尤其需要备份。仅使用旧签名的 v3.1.x 用户需要在验证备份后卸载重装；卸载会删除应用内部密钥。NKEM v1/v2 不再支持。

README 使用专用圆角展示图；Android 保留现有方形白底图案，Windows CLI/GUI EXE 保留方形图案并将外部白色区域改为透明。Windows 应用未进行 Authenticode 签名。

## 多人加密

一个文件可以同时加密给最多 64 位接收方，每位接收方用自己的私钥都能解开，其他人无法解密。
桌面 GUI 在“公钥通讯录”页面勾选多位联系人后点击“加密给所选联系人”，或在加密页的接收方列表中勾选；
Android 在“公钥通讯录”页面勾选“选为接收方”后点击“加密给所选接收方”。默认写出带签名的 NKEM v5，
1 至 64 位接收方都是这一种格式；开启不签名加密时，只选一位写出 NKEM v3，选择两位及以上写出一个 NKEM v4 文件。每位联系人都会在加密前重新读取并由 Core 校验指纹，
任何一位缺失、损坏或指纹不符都会让整个操作失败并指出该联系人，不会跳过或改用其他公钥。
CLI 在原有命令后列出多个公钥即可，示例见[参数化命令](#参数化命令)。

NKEM v4 和 v5 为每位接收方保存一份 X448 + ML-KEM-1024 封装和被包装的文件密钥，文件数据只加密一次；
HMAC-SHA512 头部 MAC 保证所有接收方解出相同内容。格式见 [`docs/NKEM-v4.md`](docs/NKEM-v4.md) 和 [`docs/NKEM-v5.md`](docs/NKEM-v5.md)。
所有平台的解密都会自动识别 v3、v4 与 v5。多人加密自 v4.0.0 起提供，签名的 v5 自 v5.0.0 起提供；NekoKEM v3.3.2 及更早版本无法打开 v4 文件，4.x 及更早版本无法打开 v5 文件。

## Android 公钥通讯录

在侧边菜单的“公钥通讯录”导入接收方公钥并填写备注，之后在加密页选择已保存条目。
支持编辑备注、删除、相同指纹去重及 App 内持久保存。每次使用都会通过现有 Core
重新校验公钥和指纹；条目失效时需要显式重选。备注仅用于识别，请与接收方核对指纹。
自己的默认密钥与通讯录独立保存，且公私钥始终属于同一密钥对：导入的私钥必须与已存公钥配对，
替换自己的公钥需要确认，本机已有私钥时还需输入其口令。密码参数和文件格式不变。功能说明和设备测试见
[Android 文档](android/README.md#公钥通讯录)。本版同时支持 Android 预测性返回：
二级页面和侧边菜单随返回手势跟手移动，详见 [预测性返回](android/README.md#预测性返回)。
以上功能自 v3.3.2 起提供；v3.3.1 及更早版本不包含。

Android 所有本机密钥变更在进程内串行，并与 Core 共用目录锁。启动仅清理超过 24 小时的本应用临时候选和空输出备份；潜在恢复副本保留并提示。口令对话框禁止截图和录屏，应用持有的口令数组用后及时清零；Compose 和输入法产生的不可变字符串副本不能可靠清零。应用明确排除云备份和设备迁移。SAF 保存失败会尝试恢复原内容，但提供方可能留下空目标，需要手动删除。发布版启用 R8，CI 对压缩后的构建重复 JNI 和回调设备测试；详见 [Android 安全边界](android/README.md)。

## 桌面 GUI 公钥通讯录

Windows、macOS 与 Linux 的桌面 GUI 提供“公钥通讯录”页面：
可从文件或粘贴内容保存接收方公钥，添加、编辑备注，确认后删除；加密页可选择“通讯录”中的条目，
条目上的“用于加密”会打开加密页并选中该条目。列表和选择框显示完整 SHA-256 指纹，相同指纹只保存一次。
条目保存在语言设置旁的私有 `contacts` 目录，仅包含 Core 规范化后的公钥、指纹、来源文件名和备注。
每次加密都会重新读取条目并由现有 Core 校验指纹；条目缺失、损坏、权限异常或指纹不符时会报错，
要求重新选择，不会改用其他公钥。备注仅用于识别，请与接收方核对完整指纹。五种界面语言同步更新，
密码参数、文件格式和秘密清理机制不变。详见 [桌面 GUI 文档](desktop/README.md#public-key-contacts--公钥通讯录)。
此功能自 v3.3.2 起提供；v3.3.1 及更早版本不包含。

桌面端加解密遇到已有输出时先提示，确认覆盖后重试；解密重试需要重新输入口令。未经确认的操作最终采用原子“不覆盖”提交，操作途中出现的目标也不会被覆盖；在既不支持硬链接也不支持不覆盖重命名的卷上（如 macOS 上的 FAT、exFAT 和部分网络挂载），改为在普通重命名前一刻检查目标。后端仅接受同一会话上次 `key-exists` 或 `output-exists` 返回的完全相同路径，确认在五分钟内有效且被下一次操作消耗。POSIX 粘贴密钥优先使用安全的 `$XDG_RUNTIME_DIR`，macOS 上其次使用不进入 Time Machine 的用户临时目录，最后使用私有 `~/.nekokem-tmp`；暂存文件关闭 stdio 缓冲、不执行 `fsync`。多选列表显示指纹的前 23 个字符（8 字节），通讯录列表和加密完成页显示完整指纹；名称过滤控制字符、分隔符和全部 Unicode 格式字符，零宽连接符和非连接符只在两个可见的非 ASCII 字符之间保留。

## Linux CLI 安装

Linux x86_64/aarch64 CLI 发行包没有运行时共享库依赖。安装脚本下载最新已发布
Release 中与本机架构匹配的包（只解析一次，所有下载都来自同一发布；
`NEKOKEM_RELEASE_TAG=v6.1.0 sh install.sh` 安装指定版本，安装的程序必须报告该版本），先使用 Release 顶层 `SHA256SUMS.txt` 验证
归档，再验证包内文件的 SHA-256：

```sh
curl --fail --location --output install.sh \
    https://raw.githubusercontent.com/Shixiaoshi0417/NekoKEM/main/linux/install.sh
less install.sh
sh install.sh
```

校验和只能检查下载完整性，不能证明来源。`NEKOKEM_VERIFY_ATTESTATION=1 sh install.sh` 还会使用 `gh attestation verify` 校验来源证明；仅适用于 `v4.1.0` 之后带证明的发布，`v4.1.0` 及更早版本没有来源证明，会拒绝安装。

## 安装依赖

Debian 13：

```sh
sudo apt install libssl-dev build-essential
```

需要 OpenSSL 3.5 或更高版本，因为 ML-KEM 的 EVP 支持从 OpenSSL 3.5 开始提供。各平台的源码构建与 CI 固定使用 OpenSSL 4.1.1，并校验官方源码 SHA-256。

如需构建 AFL++ fuzz harness，额外安装：

```sh
sudo apt install afl++
```

## 编译

```sh
make -C linux
```

构建使用 C17，并链接 OpenSSL `libcrypto`。Hybrid 私钥保护使用 OpenSSL provider 提供的 Argon2id，不需要额外安装 `libargon2`。默认构建启用 `-Werror`、`-fstack-protector-strong`、`-D_FORTIFY_SOURCE=3`、`-fPIE` 和 `-pie`。

可执行文件位于 `linux/nekokem`。下文的 `./nekokem` 示例假定当前目录为 `linux/`，或已将该可执行文件复制到当前目录。

GitHub Actions 统一使用 [CI](.github/workflows/ci.yml) 和 [Release](.github/workflows/release.yml)。CI 在 PR 和 main 推送时构建并执行所有平台的安全、语言、互操作、性能和 GUI 回归检查；Release 通过手动运行或 `v*` 标签构建 Linux CLI 归档和 GUI 安装/便携包、Android 签名 APK、Windows CLI/GUI 压缩包及 macOS arm64 包。签名身份与构建产物说明见[构建工作流文档](release/README.md)。

Publish 按已知 release ID 上传和发布，分页检查现有版本；只有最高正式语义版本才设为 Latest。匹配的部分草稿可以续传，上传或校验失败会恢复草稿；恢复失败会明确报告 release ID 和未确认的状态。Publish 校验 Windows CLI/GUI 包内的版本、源码提交和构建运行记录。CI 检查应用、打包参数与 Android 签名校验中的版本一致性，不自动修改版本号。

Rust、Node 和 Python 分别固定为 `1.99.0`、`24.21.0` 和 `3.13.16`。MSYS2 使用滚动仓库，保留完整更新以避免历史包组合和局部升级造成 ABI、依赖不匹配，并记录实际编译器版本。Release 继续无缓存构建，APK 构建与签名分离，签名只允许在 `main` 上执行；详见 [发布流程](release/README.md)。

## Windows CLI 与 GUI

v6.1.0 提供原生 Windows 10/11 x64 CLI 便携包 `nekokem.exe`，以及 GUI 的 MSI 安装包、EXE 安装程序和 ZIP 便携包。CLI 与 Linux 共用完整参数解析和五项菜单；双击 EXE 或不带参数运行即可进入菜单。构建、使用和导入私钥权限说明见 [Windows CLI 文档](windows/README.md)，文件安全设计见 [Windows 文件层说明](windows/SECURITY-DESIGN.md)。CLI 运行不需要 MSYS2 或 OpenSSL DLL；构建使用 MSYS2 UCRT64 与固定 OpenSSL 4.1.1。

GUI 是 Compose Multiplatform 应用，界面与 Android 一致，提供 MIUIX（默认）和 Material 3 Expressive 两种风格；通过桥接库调用同一 C17 Core，提供系统文件选择、进度和取消。应用自带 Java 运行时，不需要 WebView2 Runtime；详见 [桌面 GUI 文档](desktop/README.md)。6.0.0 起另有 EXE 安装程序 `NekoKEM-Windows-GUI.exe`，双击即可安装，装的是与 MSI 相同的应用；CI 用它静默安装并启动装好的程序。CLI、GUI、MSI 和 EXE 安装程序均未进行 Authenticode 签名。

Windows 仅支持本地固定 NTFS，检查所有者与 ACL，并拒绝网络、设备、替代数据流及重解析点路径。协议、密码参数及 64 KiB 流式分块不变；Windows 断电持久性不能当作 POSIX 目录 fsync 已验证。Windows 语言配置使用系统 LocalAppData/NekoKEM；无 Locale 环境覆盖时读取 Windows 显示语言。下文的 POSIX 配置路径适用于 Linux 和 macOS CLI。

## macOS Apple Silicon CLI 与 GUI

v6.1.0 提供面向 M 系列 Apple Silicon Mac 的原生 `arm64` CLI 和原生 SwiftUI GUI。CLI 包名为 `NekoKEM-macos-arm64.tar.gz`；GUI 包为 `NekoKEM-macos-arm64-GUI.zip`（包含 `.app`）和 `NekoKEM-macos-arm64-GUI.dmg`，可从本版 Release 下载。详见 [macOS 构建与使用说明](macos/README.md) 和 [桌面 GUI 文档](desktop/README.md)。不提供 Intel/Rosetta 构建。

CLI 与 Linux 共用参数解析、五项菜单和语言目录。GUI 在 macOS 26 上采用 Apple 的液态玻璃设计，最低支持 macOS 13，更早的系统使用回退外观。两者静态链接固定 OpenSSL 4.1.1，保留其 arm64 汇编加速；运行仍依赖 macOS 系统库与框架。CLI 构建设置 macOS 11.0 deployment target，原生 CI 在 `macos-15` 上运行；GUI 使用 macOS 26 SDK 构建并在 `macos-26` 上运行 CI。这不代表已验证更早系统的实机或每代 M 系列芯片的兼容性、性能。

macOS 文件层保留严格的所有者、权限、符号链接和硬链接检查，受保护文件与目录只允许空或 deny-only 扩展 ACL，并检查 APFS/HFS+ 大小写及 Unicode 名称别名。普通输出文件要求 `fsync` 与 `F_FULLFSYNC`，提交后要求父目录 `fsync`，失败时不静默降级；详细限制与测试边界见 [macOS 文件安全设计](macos/SECURITY-DESIGN.md)。Core 6.0 读写 NKEM v3、v4、v5，读取 NKPR v1、v2、v3 并写入 NKPR v3，密码参数及 64 KiB 流式分块与其他平台相同。包只有 ad-hoc 签名，未使用 Developer ID，也未进行 Apple 公证；这不能证明发布者身份或保证通过 Gatekeeper。

## iOS 无签名 IPA

iOS 应用与 macOS GUI 共用 SwiftUI 界面、Rust bridge 和 C17 Core，以四个标签页呈现文件、密钥、通讯录和设置，支持 iPhone 与 iPad（`arm64`，iOS 16 或更新版本）。发布包 `NekoKEM-iOS-arm64-unsigned.ipa` 未签名，需要用 AltStore、SideStore、TrollStore 等自签工具安装：TrollStore 可长期使用，免费 Apple ID 重签的应用通常每 7 天需要续签。iOS 应用不在后台检查更新，设置页可打开 Release 页面。构建、文件位置与安装说明见 [iOS 说明](ios/README.md)。iOS 12.2 到 15 的设备使用旧版 `NekoKEM-iOS-legacy-arm64-unsigned.ipa`：UIKit 界面，提供加解密、密钥、通讯录和设置的核心功能，见 [iOS 旧版说明](ios-legacy/README.md)。

## Linux GUI

Linux GUI 支持 `x86_64` 与 `aarch64`（ARM64），与 Windows 使用同一个 Compose Multiplatform 应用：MIUIX 与 Material 3 Expressive 两种风格、五语言自动检测、系统文件选择、进度和取消。每种架构提供 `NekoKEM-linux-<架构>-GUI.deb`、`NekoKEM-linux-<架构>-GUI.rpm` 和 `NekoKEM-linux-<架构>-GUI.tar.gz`。Ubuntu 使用 `sudo apt install ./NekoKEM-linux-x86_64-GUI.deb`；Fedora 使用 `sudo dnf install ./NekoKEM-linux-x86_64-GUI.rpm`，ARM64 将文件名中的架构换为 `aarch64`。安装后可从系统应用菜单打开。图标直接使用现有透明外部白色区域的方形 PNG，README 仍用圆角展示图。

构建与原生 CI 基线为 Ubuntu 24.04，CI 另在同架构 Fedora 44 容器中安装并启动 RPM。应用自带 Java 运行时；运行需要 glibc 2.39 或更新版本，DEB/RPM 依赖 Noto Sans CJK 字体和 `curl`（检查更新）。OpenSSL 4.1.1 静态链接进桥接库并隐藏符号，保留完整 RELRO、立即绑定和不可执行栈。Linux 文件权限、认证后提交及取消清理沿用 CLI/Core；NKEM、NKPR、KDF 参数与 64 KiB 流式处理不变。详见 [桌面 GUI 文档](desktop/README.md)。

v6.1.0 Release 包含上述两种架构的全部 Linux GUI 安装包、便携包、AppImage 和 Flatpak 包，现有静态 Linux CLI 包继续保留。原生窗口测试使用 X11 会话，不代表已验证所有 Linux 发行版或 Wayland 实机。

### AppImage

6.0.0 起每种架构还提供 `NekoKEM-linux-<架构>-GUI.AppImage`：单个文件，不需要安装或 root 权限，`chmod +x` 后直接运行。它通过 FUSE 挂载自身，系统需要 `fusermount3`（Debian/Ubuntu 的 `fuse3` 包）；没有 FUSE 时加 `--appimage-extract-and-run` 运行。与便携包一样，AppImage 不会带来中日韩字体和 `curl`，需要系统自行安装。文件开头的 AppImage 运行时取自 AppImage 项目 [type2-runtime](https://github.com/AppImage/type2-runtime) 的固定版本，构建时核对其发布签名和 SHA-256；CI 通过 FUSE 启动 AppImage 并确认窗口打开。v5.2.0 及更早的发布不含 AppImage。

### Arch Linux

Arch Linux 使用仓库中的 [`linux/arch/PKGBUILD`](linux/arch/PKGBUILD)（包名 `nekokem-bin`）：它把已发布的静态 CLI 和 GUI 便携包重新打成 pacman 包，不在本机编译。GUI 装到 `/opt/nekokem`，同时提供 `nekokem`、`nekokem-gui` 命令和应用菜单项，并依赖 Arch 官方仓库的 `noto-fonts-cjk` 与 `curl`。x86_64 与 Arch Linux ARM 的 aarch64 都可用：

```sh
git clone --depth 1 https://github.com/Shixiaoshi0417/NekoKEM.git
cd NekoKEM/linux/arch && makepkg -si
```

PKGBUILD 固定指向某个已发布版本并核对其 SHA-256，发布新版本后由 `scripts/update_arch_package.py <版本>` 更新版本号、校验值和 `.SRCINFO`（也可直接作为 AUR 包内容）。CI 在 archlinux 容器中用本次构建的归档执行 `makepkg`、`pacman -U` 安装，并以中英文启动 GUI 确认窗口打开。

### Flatpak

Flatpak 应用 ID 为 `io.github.shixiaoshi0417.NekoKEM`，GUI 与 `nekokem` 命令行都在其中，运行在 Flathub 的 Freedesktop 26.08 运行时上，x86_64 与 aarch64 都可用。6.0.0 起每种架构提供单文件包 `NekoKEM-linux-<架构>-GUI.flatpak`，安装时会从 Flathub 取运行时：

```sh
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user ./NekoKEM-linux-x86_64-GUI.flatpak
flatpak run io.github.shixiaoshi0417.NekoKEM
flatpak run --command=nekokem io.github.shixiaoshi0417.NekoKEM --help
```

仓库中的 [`linux/flatpak`](linux/flatpak/README.md) 清单从已发布的归档构建，文件选择框需要 6.0.0 或更新版本，清单指向 6.0.0 后即可直接构建和上架。沙盒不开放任何文件系统权限：要处理的文件、密钥文件和解密目录都在桌面的文件选择框（xdg-desktop-portal）中选择，应用只能访问选中的文件和目录；新生成和升级的密钥先在沙盒内的私有目录里写好，再复制到选定位置。沙盒内的 `nekokem` 命令行只能访问自己的数据目录，处理其他文件时需临时授权目录（如 `--filesystem=xdg-documents`）或改用静态命令行归档。沙盒不联网，Flatpak 版不检查更新，由 Flatpak 负责更新；图形走 X11（Wayland 下经 XWayland）。设置、通讯录和语言保存在 `~/.var/app/io.github.shixiaoshi0417.NekoKEM/config/nekokem`，与 DEB/RPM 版的 `~/.config/nekokem` 分开。中日韩字体沿用系统已安装的字体。清单同样固定指向已发布版本，发布后由 `scripts/update_flatpak_manifest.py <版本>` 更新；CI 在两种架构上用本次构建的归档打包、安装，以中英文启动 GUI 确认窗口打开。上架 Flathub 需要维护者本人提交，步骤见 [linux/flatpak/README.md](linux/flatpak/README.md)。

## 语言设置

Android、Windows/macOS/Linux GUI 和 CLI 支持简体中文（`zh-CN`）、繁体中文（`zh-TW`）、英语（`en`）、日语（`ja`）和韩语（`ko`）。默认跟随系统；不支持的语言回退英语。中文 CN/SG 地区匹配简体，TW/HK/MO 匹配繁体；en/ja/ko 的其他地区匹配对应语言。Android 跟随系统时会响应系统语言变化；CLI 和桌面 GUI 启动时检测语言，GUI 也可在语言选择器中重新选择跟随系统。

Android 在 **设置 → 语言** 中选择 **跟随系统** 或指定语言。选择会持久保存并刷新界面。Android 13 及以上与系统级应用语言设置共用同一偏好；旧系统使用私有偏好设置。文件操作结束后可切换语言。页面和对话框支持滚动，以容纳长文本及较大字体。

CLI 示例：

```sh
./nekokem --lang ja --help
./nekokem --lang zh-TW encrypt hybrid test.txt test.nkem keys/public.key
./nekokem --set-lang ko
./nekokem --set-lang system
./nekokem --lang system --help
```

`--lang` 仅影响本次命令。Linux 和 macOS 的 `--set-lang` 将默认语言保存到 `$XDG_CONFIG_HOME/nekokem/language`；XDG_CONFIG_HOME 未设置或为相对路径时使用 `$HOME/.config/nekokem/language`。配置文件权限为 `0600`，无需 root 权限。优先级为 `--lang` → 已保存设置 → `LC_ALL` → `LC_MESSAGES` → `LANG` → 平台默认语言（Linux 为英语，macOS 通过 CoreFoundation 读取首选语言）。`system` 恢复自动检测；无效或损坏的设置安全回退系统检测。系统检测支持 `zh_CN.UTF-8`、`ja_JP.UTF-8` 等常见 POSIX Locale。显式 ASCII 或非 UTF-8 终端设置下 CLI 提示回退英语；macOS 未设置 Locale 环境变量的原生应用按 UTF-8 处理。全局语言选项放在命令之前；命令之后的文件参数按原样处理。可使用 `--` 显式结束全局选项解析。语言配置和帮助不会交互询问语言。

协议标识、密码学算法名、CLI 参数、环境变量名及 `--version` 输出保持不变。上游 OpenSSL/操作系统的诊断细节保留原文。这些语言参数从 v3.2.0 开始提供，旧版二进制可能不支持。

## 目录结构

交互模式统一使用以下目录：

```text
plaintext/
  明文文件

encrypted/
  NKEM 密文文件

keys/
  密钥文件
```

`plaintext/`、`encrypted/` 和 `keys/` 会在对应操作需要时以 `0700` 创建。若目录已经存在，程序会拒绝符号链接、非目录、非当前用户所有或权限不是 `0700` 的路径。参数化兼容命令仍允许通过 `output_file` 手动指定完整输出路径。

## 默认交互模式

直接运行：

```sh
./nekokem
```

选择简体中文时显示：

```text
====================
      NekoKEM
====================

1. 生成密钥
2. 加密文件
3. 解密文件
4. 查看公钥指纹
5. 退出
```

交互模式的加密写出带签名的 NKEM v5：用 `keys/private.key.enc` 签名，并提示输入该私钥的密码。不签名的 NKEM v3/v4 只能用参数化命令的 `--unsigned` 写出。密钥建立和文件加密仍为 X448 + ML-KEM-1024、HKDF-SHA512 和 AES-256-GCM。

### 生成密钥

选择“生成密钥”会确保当前工作目录存在权限为 `0700` 的 `keys/`，并生成：

- `keys/public.key`：四段式身份公钥，依次为 X448、ML-KEM-1024（加密）和 Ed448、ML-DSA-87（签名）的明文公钥；
- `keys/private.key.enc`：包含对应四个私钥 PEM 的加密 NKPR v3 容器（带密钥承诺），权限为 `0600`。

生成前会要求输入并确认私钥保护密码；终端回显在两次输入期间均关闭。不会创建明文 `private.key`。

生成密钥绝不覆盖已有密钥：只要 `keys/public.key` 或 `keys/private.key.enc` 已存在，程序会在询问密码前直接拒绝，两个文件保持不变。确需更换密钥时，请先备份旧私钥（用旧公钥加密的文件只能用旧私钥解密），再使用下文的 `keygen --replace`。

### 加密文件

可以输入公钥文件路径，也可以粘贴 PEM 公钥块（旧版密钥两个，身份密钥四个）。随后输入原文件路径，并输入 `keys/private.key.enc` 的密码用于签名；没有该私钥时加密会失败，并提示先生成密钥或改用参数化命令。程序会确保当前工作目录下存在权限为 `0700` 的 `encrypted/` 目录；如果不存在则自动创建。

输出只使用原文件名，并保存到 `encrypted/`，同时追加 `.nkem`：

```text
plaintext/test.jpg -> encrypted/test.jpg.nkem
```

### 解密文件

可以输入私钥文件路径，也可以继续粘贴兼容的明文 PEM 私钥块（旧版密钥两个，身份密钥四个）。私钥文件内容是 NKPR 容器时（按文件头识别，与扩展名无关，例如 Android 导出的 `private.nkpr`），程序会自动关闭终端回显并提示输入密码，在内存中认证、解密并解析 NKPR；解出的 PEM 不会写入磁盘。旧的明文 PEM 私钥（如 `private.key`）不需要密码。

粘贴旧式私钥内容时终端回显同样会被临时关闭；内部使用的 `0600` 临时密钥文件会在操作结束后删除。在隐藏输入的提示处按 Ctrl+Z 时，程序暂停期间恢复回显，`fg` 继续后再次隐藏。粘贴加密 PKCS#8 PEM 会立即拒绝并提示改用 NKPR 文件。Windows 检测到不能可靠关闭回显的 mintty/MSYS 伪终端时拒绝秘密输入，请改用 Windows Terminal 或重定向标准输入。

交互解密拒绝已存在的 `plaintext/<name>`，包括输入口令期间才创建的目标；最终提交采用原子“不覆盖”操作；在既不支持硬链接也不支持不覆盖重命名的卷上，改为在普通重命名前一刻检查目标。菜单选 5 或遇到 EOF 的退出状态等于最近一次操作结果，尚未操作视为成功。只有新设置的私钥口令要求有效 UTF-8，解锁已有密钥仍按原字节解释。显示文件名和路径时把终端控制、双向控制和零宽字符替换为 `?`，文件操作仍使用原始路径。

输入文件必须以 `.nkem` 结尾。程序会确保当前工作目录下存在权限为 `0700` 的 `plaintext/`；如果不存在则自动创建。输出只使用容器文件名，自动去掉 `.nkem`，并恢复到 `plaintext/`：

```text
encrypted/test.jpg.nkem -> plaintext/test.jpg
```

解密仍使用原子输出。只有 Hybrid 密钥解封装及 AES-GCM 认证全部成功，v5 文件的两个签名也都通过，目标文件才会提交；失败时不会留下未认证明文。解密成功后显示签名状态和签名者指纹，文件记录了原文件名时一并显示。

### 公钥指纹

“查看公钥指纹”接受公钥文件或粘贴内容，并显示大写、冒号分隔的 SHA-256 指纹。四段式身份公钥显示身份指纹：对固定的二进制身份编码（四个原始公钥，见 [`docs/NKEM-v5.md`](docs/NKEM-v5.md#identity-fingerprint)）加域分隔字符串后取 SHA-256。旧版两段式公钥显示旧版指纹，输入是带域分隔字符串的两个公钥 DER SubjectPublicKeyInfo 编码，按 X448、ML-KEM-1024 顺序排列，每段前带 4 字节大端长度。两种指纹都不受 PEM 换行方式影响。

## 参数化命令

参数化命令供脚本和开发测试使用。默认 keygen 与交互模式一致，生成受密码保护的 Hybrid 密钥：

```sh
./nekokem keygen
```

`keygen hybrid` 保留为含义相同的显式兼容别名：

```sh
./nekokem keygen hybrid
```

两种写法都会提示输入两次密码，且不会把密码放入命令行参数；输出 `keys/public.key` 与 `keys/private.key.enc`。已有任一密钥文件时直接拒绝，不会覆盖。

确需轮换密钥时，先备份旧私钥，再显式使用 `--replace`；程序会提醒用旧公钥加密的文件只能用旧私钥解密，并在询问密码前给出按 Ctrl+C 放弃的机会：

```sh
./nekokem keygen --replace
```

默认加密写入带签名的 NKEM v5：用 `keys/private.key.enc`（或 `--sign-key` 指定的私钥）签名，会提示输入该私钥的密码。解密时 Core 验证签名并显示签名状态和签名者指纹：

```sh
./nekokem encrypt hybrid test.txt encrypted/test.nkem keys/public.key
./nekokem decrypt hybrid encrypted/test.nkem output.txt keys/private.key.enc
```

`--trust <公钥>`（可多次）指定可信签名者；`--require-signature` 拒绝未签名文件，`--require-trusted` 只接受可信签名者，均由 Core 执行，不满足时不写出明文。`--save-signer <路径>` 保存签名者公钥，核对指纹后可作为联系人使用：

```sh
./nekokem decrypt hybrid --trust alice.key --require-trusted encrypted/from-alice.nkem output.txt keys/private.key.enc
```

`reencrypt hybrid` 把已加密的文件换成另一把密钥：用 `keys/private.key.enc`（或 `--key` 指定的私钥）打开文件，再为列出的公钥重新加密，默认用同一把私钥签名并保留原文件名，不留下明文文件。输出可以就是输入文件；`--trust`、`--require-signature`、`--require-trusted` 检查原文件的签名，`--unsigned`、`--drop-name` 作用于新文件：

```sh
./nekokem reencrypt hybrid encrypted/test.nkem encrypted/test.nkem bob.key
```

接收方仍在使用 NekoKEM 4.x 或更早版本时，用 `--unsigned` 写入不签名的 NKEM v3/v4（接收方无法确认文件来自你），并把 `export-legacy-public-key` 导出的旧版公钥交给对方。旧版密钥对可用 `upgrade-key` 就地升级为身份密钥，加密密钥和密码不变：

```sh
./nekokem encrypt hybrid --unsigned test.txt encrypted/test-v3.nkem keys/public.key
./nekokem export-legacy-public-key keys/public.key legacy-public.key
./nekokem upgrade-key
```

在原有加密命令后列出两个或更多公钥，会写出一个所有接收方都能解密的文件（默认签名为 NKEM v5，`--unsigned` 时为 NKEM v4）；任一公钥无效或重复时不会创建输出：

```sh
./nekokem encrypt hybrid test.txt encrypted/team.nkem alice.key bob.key carol.key
```

私钥文件内容是 NKPR 时，Hybrid decrypt 会自动提示一次密码；判断依据是文件头，不看扩展名。为兼容已有部署，命令仍接受包含 X448、ML-KEM-1024 两个 PEM 块的旧式明文 `private.key`。

NKPR v1、v2 格式的私钥（NekoKEM 5.2 及更早版本生成）不带密钥承诺，别人写的这种文件可以被构造成能用多个口令打开，借你输入口令来一次试多个候选。因此 CLI 只在 `keys/private.key.enc` 打开它们；其他路径上的旧格式私钥会在询问口令之前被拒绝，只有加上 `--legacy-private-key`（解密时用于私钥，加密时用于 `--sign-key`，`upgrade-key <公钥> <私钥>` 时用于给出的私钥）才会打开。`keys/private.key.enc` 按当前工作目录解析，所以只在你自己的密钥目录里运行 CLI；在别人给的目录里，其中的 `keys/private.key.enc` 也会被当成你自己的私钥。这个选项只用于你自己从旧版导出的私钥。用旧格式的 `keys/private.key.enc` 时会提示运行 `upgrade-key`，它会把私钥重写为 NKPR v3，密码不变：NKPR v2 私钥的密钥也不变，4.x 的 NKPR v1 私钥会同时添加签名密钥，公钥随之改变。需要把私钥交给 NekoKEM 5.2 及更早版本时，用 `export-legacy-private-key` 导出 NKPR v2 副本：

```sh
./nekokem decrypt hybrid --legacy-private-key encrypted/old.nkem old.txt backup/private.key.enc
./nekokem upgrade-key
./nekokem export-legacy-private-key private-for-5.2.enc
```

`change-password` 更改私钥密码，密钥和指纹不变：先输入当前密码，再两次输入新密码，私钥按新密码重写为 NKPR v3。不带参数时作用于 `keys/` 下的本机密钥对，也可以像 `upgrade-key` 一样给出公钥和私钥路径；4.x 密钥需先运行 `upgrade-key`。

```sh
./nekokem change-password
```

输出路径不能是本次操作使用的密钥文件：解密时不能写到私钥上，加密时不能写到任一公钥上。公钥读取拒绝符号链接。对已存在的普通文件比较身份，`./keys/../keys/private.key.enc` 这类指向同一文件的别名会被拒绝；此检查不承诺隔离所有路径解析或忽略锁的外部写入。

命令可以使用其他位置的相应 PEM 密钥：

```text
./nekokem encrypt hybrid input_file output_file public.key
./nekokem decrypt hybrid input_file output_file private.key.enc
```

输入必须是普通文件。工具使用分块 I/O，不会把整个文件载入内存。输出先写入同目录下权限为 `0600` 的临时文件并执行 `fsync`；加密成功或 GCM 标签验证成功后才原子重命名为目标文件，随后 `fsync` 父目录。认证失败、密钥错误、取消或容器解析失败不会提交解密目标文件。

## NKPR 加密私钥格式

NKPR 是独立于 NKEM 文件容器的私钥存储格式。version 1 保存旧版两段式密钥，version 2 保存四段式身份密钥，version 3 是在 version 2 的 salt 之后加入 32 字节密钥承诺的身份密钥；三者的头部布局和参数相同。新生成和升级的密钥都写 version 3。NKPR 固定使用：

- Argon2id：64 MiB（`65536` KiB）、3 次迭代、并行度 4、Argon2 version 1.3；
- 32 字节随机 salt；
- 32 字节派生密钥；
- AES-256-GCM、12 字节随机 nonce、16 字节认证标签。

固定头部为 36 字节，所有多字节整数采用大端序：

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 4 | magic：ASCII `NKPR` |
| 4 | 1 | container version：`1`、`2`，或带密钥承诺的 `3` |
| 5 | 1 | KDF id：`1`，Argon2id |
| 6 | 1 | cipher id：`1`，AES-256-GCM |
| 7 | 1 | flags：`0` |
| 8 | 4 | Argon2 memory cost：`65536` KiB |
| 12 | 4 | Argon2 iterations：`3` |
| 16 | 4 | Argon2 parallelism：`4` |
| 20 | 4 | Argon2 version：`0x13` |
| 24 | 2 | salt 长度：`32` |
| 26 | 1 | nonce 长度：`12` |
| 27 | 1 | tag 长度：`16` |
| 28 | 8 | 加密后的 PEM 长度 |

头部后依次为：

```text
32-byte salt || 12-byte nonce || encrypted hybrid private PEM || 16-byte tag
```

`header || salt || nonce` 全部作为 AES-GCM AAD。读取器严格验证版本、算法、参数、长度和 GCM 标签；错误密码与任何受认证字段或密文的修改都会失败，并对外统一报告无法解锁私钥，不区分错误口令与容器损坏。解密缓冲区即使在标签验证前产生数据也始终只驻留内存，并在失败路径清零。

AES-GCM 不具备密钥承诺性：NKPR v1、v2 不保证一个容器只能由唯一口令或保护密钥认证，也不提供跨保护密钥的明文一致性保证。NKPR v3 为此加入密钥承诺，见下段。NKEM v4/v5 通过头部 HMAC-SHA512 承诺文件密钥，不受此限制；各处 AES-GCM 的评估和 NKPR v3 设计见 [密钥承诺评估](docs/key-commitment.md)。

NKPR v3 在 NKPR v2 的 salt 之后加入 32 字节密钥承诺，一个容器只能被一个口令打开。各端生成和升级的密钥都写 NKPR v3。Core 只在调用方声明「这是本机自己的私钥」时才接受 NKPR v1、v2，CLI 的规则见上文[参数化命令](#参数化命令)。Android 只把应用内的密钥当作自己的私钥；导入旧格式私钥时，在输入口令之前先弹出说明，确认是自己从旧版导出的私钥后才打开（v1 可选立即升级为身份密钥，或在 3 秒警告后按旧格式导入），临时私钥则拒绝旧格式；桌面 GUI 只把设置里的「我的私钥」当作自己的私钥，见[桌面 GUI 文档](desktop/README.md)。自己的 NKPR v2 私钥解锁后会改写为 NKPR v3，Android 和桌面 GUI 都可以导出给 5.2 的私钥副本。

## NKEM v3 hybrid 文件格式

v3 使用 X448、ML-KEM-1024、共享秘密组合和 HKDF-SHA512，并将 HKDF salt 与 AES-GCM nonce 分离。每个文件分别通过 `RAND_bytes` 生成 32 字节 salt 和 12 字节 nonce；两者连同固定头部、X448 临时公钥和 ML-KEM 密文一起纳入 GCM AAD。完整布局见 [`docs/NKEM-v3.md`](docs/NKEM-v3.md)。`nekokem_encrypt_file()` 写出 v3，`nekokem_decrypt_file()` 接受 v3、v4 与 v5（v5 会完整验证签名，但不应用签名策略）。

## NKEM v4 多接收方文件格式

v4 用随机 32 字节文件密钥只加密一次文件数据，并为每位接收方（最多 64 位）各保存一条记录：X448 临时公钥、ML-KEM-1024 密文和用 AES-256-GCM 包装的文件密钥。包装密钥由 HKDF-SHA512 从该接收方的两个共享秘密派生，并绑定 X448 临时公钥与接收方 X448 公钥。HMAC-SHA512 头部 MAC 覆盖头部、salt 和全部接收方记录，承诺文件密钥，使所有接收方解出相同内容；记录不含指纹，解密时尝试全部记录。不可关联性仅面向不持有相应私钥的非收件人：收件人可以识别自己的记录，并跨文件确认自己参与；统一错误和完整试解不会阻止收件人进行这种识别。完整布局见 [`docs/NKEM-v4.md`](docs/NKEM-v4.md)。`nekokem_encrypt_file_multi_with_progress()` 为两个及以上公钥写出 v4，只有一个公钥时写出 v3。

## NKEM v5 签名文件格式

v5 在 v4 多接收方结构上加入发送方认证：发送方用四段式身份密钥（X448、ML-KEM-1024、Ed448、ML-DSA-87）对整个容器做 Ed448 + ML-DSA-87 混合签名，两个签名都通过才接受文件。签名和发送方身份用文件密钥加密，只有接收方能看到是谁发送的。一个格式覆盖 1 至 64 位接收方；身份私钥保存为 NKPR v3（5.2 及更早版本写 NKPR v2），旧的两段式密钥可升级。完整布局、签名策略和升级规则见 [`docs/NKEM-v5.md`](docs/NKEM-v5.md)。`nekokem_encrypt_file_v5_with_progress()` 默认写出 v5，`nekokem_decrypt_file_verified_with_progress()` 解密 v3、v4、v5 并按策略检查签名。

## 安全实现说明

### OpenSSL EVP

- X448、ML-KEM-1024、HKDF、Argon2id 和 AES-256-GCM 均使用 OpenSSL EVP/provider API，不自行实现密码算法，也不引入 liboqs；导入公钥和容器中的 X448 临时公钥必须使用规范编码 `u < p`，现有正常密钥不受影响；
- 所有 `EVP_PKEY`、`EVP_PKEY_CTX`、`EVP_CIPHER_CTX`、`EVP_KDF`、`EVP_KDF_CTX`、`EVP_MD_CTX` 和 `BIO` 都有统一的成功/失败释放路径；
- OpenSSL 错误路径通过 `ERR_get_error()` 循环取出并清空当前线程的错误队列；
- 私钥保留在 OpenSSL 的不透明 `EVP_PKEY`/provider 对象内，不导出原始私钥副本，并使用 `EVP_PKEY_free()` 释放。

### 敏感数据清零

- `core/src/secure_mem.c` 统一提供 `secure_mem_clear()` 和 `secure_free()`，底层分别使用 `OPENSSL_cleanse()` 与 `OPENSSL_clear_free()`，不使用可能被死存储消除优化掉的 `memset()` 清理秘密；
- ML-KEM/X448 共享秘密在 HKDF 完成后立即清零释放，不再保留到整个文件操作结束；
- Hybrid HKDF 所需的 `x448_secret || mlkem_secret` 是协议要求的唯一组合副本，在 KDF 上下文释放后立即清零；
- AES 密钥和包含明文的 AES 分块缓冲区在所有成功与失败出口清零；
- 私钥密码、密码确认副本、Argon2id 派生密钥和内存中的完整 Hybrid PEM 在所有成功与失败出口清零；正确加载并解析 PEM 后立即释放密码；
- KEM 失败路径保存原始分配容量，确保即使 OpenSSL 改写输出长度，也会清零整个已分配秘密缓冲区；
- 私钥以 `O_NOFOLLOW|O_CLOEXEC` 打开，并在读取前验证为当前用户所有、`0600`、普通非空文件且硬链接数为 1；PEM 通过有大小上限的单一 OpenSSL 缓冲区和只引用该缓冲区的 memory BIO 解析，解析后立即清零释放；敏感文件流和原子输出流关闭 stdio 缓冲，减少不可控副本。

### 编译保护

- 所有警告按错误处理：`-Werror`；
- 栈破坏检测：`-fstack-protector-strong`；
- libc 边界强化：`-D_FORTIFY_SOURCE=3`；
- 位置无关可执行文件：编译使用 `-fPIE`，链接使用 `-pie`；
- 原有 `-Wall`、`-Wextra`、`-Wconversion`、`-Wshadow`、`-Wformat=2` 和 `-Wstrict-prototypes` 保持启用。

### 资源生命周期管理

- 动态资源采用单一所有者和 `goto cleanup` 路径，成功转移所有权时立即清空源指针；
- 私钥对象在解封装完成后立即释放，共享秘密在 KDF 完成后立即清零释放，AES 密钥仅存活到文件加解密结束；
- 输出仍先写入同目录的临时文件，文件内容 `fsync` 完成后才重命名，重命名后再 `fsync` 父目录；认证、解析、取消或 I/O 失败会关闭并删除临时文件；
- Linux/macOS CLI 被 SIGINT、SIGTERM、SIGHUP、SIGQUIT 或 SIGPIPE 终止时，会先删除未提交的临时输出与粘贴的密钥并恢复终端回显，再按该信号退出；正在发布的密钥对会先完成或回滚。Windows 上未提交的输出在提交前一直处于待删除状态，进程结束时由系统删除；Ctrl+C 会等正在进行的发布完成并恢复控制台回显，只有在清除该状态与发布重命名之间的瞬间被强制终止才可能留下该文件。Linux 和 macOS 上 SIGKILL、崩溃或断电仍可能留下仅所有者可读、含未经认证部分明文的 `<输出>.tmp.XXXXXX`，请删除此类文件；
- 公私钥生成使用同一个可回滚事务：两边都完成写入和 `fsync` 后才发布；第二次 rename 或目录 `fsync` 失败会尝试恢复旧公私钥（原本不存在则两边都移除）。任何一侧恢复失败立即停止回滚，保留或重新发布完整新一对，并保留旧备份；外部写入或持续 I/O 失败阻止恢复时保留新暂存副本，明确报告两边状态。跨文件事务不承诺断电原子性；
- 成对密钥提交和删除私钥持有父目录的进程间锁直到回滚和清理结束（POSIX 用 `flock`，Windows 用 `LockFileEx`）；回滚前核对已发布文件的身份，避免删除其他写入者替换后的文件。目录中仅所有者可访问的锁文件 `.nekokem-pair.lock`（POSIX 为 `0600`，Windows 为私有 ACL）会保留，运行期间不要删除；获取锁使用非阻塞有限重试，每个目录约一秒，失败提示完整锁路径；
- 读取、替换和删除密钥会检查同名 `.bak.*`、`.tmp.*` 事务残留及多硬链接，提示清理或恢复；备份在发布前最后阶段创建。删除私钥清理可识别且权限安全的自有残留，POSIX 同步父目录。未知、不安全或符号链接残留保留并提示人工处理；外部硬链接无法一并保证删除。Windows 使用保留句柄刷新和同步删除，不支持 POSIX 目录 `fsync`，不承诺相同的断电元数据持久性；
- Hybrid keygen 直接把两个私钥 PEM 写入 OpenSSL memory BIO，再加密为 NKPR 暂存文件，并与公钥一致提交；没有明文私钥输出文件或明文私钥临时文件；
- CLI 的 Core 接口当前是路径式 API。粘贴 PEM 优先使用安全的 `$XDG_RUNTIME_DIR`，macOS 上其次使用用户临时目录，否则使用 `~/.nekokem-tmp` 下独占 `0700` 目录中的 `0600`、`O_NOFOLLOW|O_CLOEXEC` 临时文件；临时明文不执行 `fsync`，在所有返回路径删除文件和目录。SIGKILL 或断电仍可能留下暂存文件，仅在确认没有进程使用后清理自己的 `nekokem-paste.*`。POSIX CLI 启动时禁止 core dump，Linux 同时禁止进程 dumpability；
- `secure_free()` 只用于 `OPENSSL_malloc()` 分配的敏感缓冲区，普通路径字符串和公开元数据仍由匹配的常规分配器释放。

## 性能测量

[大文件性能基线与复现方法](performance/README.md)记录 v3.3.1 Linux x86_64
正式发布 CLI 的 1 GiB / 8 GiB 原始样本、CPU 时间、内存和 I/O 数据。
`scripts/profile_large_files.py` 使用一次性受口令保护的密钥，逐轮验证 SHA-256，
最多同时保留两份大文件。跨版本、Linux/Windows 吞吐比较继续使用
`scripts/benchmark_throughput.py`；具体速度取决于机器、文件系统和缓存状态。

## 自动测试

```sh
make -C linux test
```

上面的 `make` 在同一台机器上回归。把一台机器加密的 `.nkem` 拿到另一台机器解密，并核对明文 SHA-256 的步骤见 [跨平台加解密往返](docs/cross-platform-roundtrip.md)。

测试会在临时目录中执行：

- 首先使用 GCC `-fanalyzer` 检查泄漏、空指针、未初始化读取、重复释放等资源问题；
- 构建启用 `-fsanitize=undefined` 且禁止恢复的临时二进制，并覆盖成功路径、缺失输入、无效输出目录、截断容器、篡改密文、无效私钥和错误私钥；
- 自动生成 NKEM/NKPR 截断、错误长度、非法版本、非法算法 ID、随机字节和超长字段，并在 UBSan 下调用正式静默解析入口；
- 对 CLI 普通输入和粘贴 PEM 分别实施单行上限，超长输入完整消费后拒绝，不会把残余字节留给下一次提示；
- 验证已有 `0700` 私有目录的类型、所有者和权限，以及私钥 `0600`、所有者、普通文件、符号链接和硬链接约束；
- 通过仅测试构建启用的故障注入覆盖短写、ENOSPC、文件/目录 `fsync`、第二次 rename、公私钥回滚和临时/备份文件清理；

- Hybrid 加密私钥 keygen、正确密码解密、SHA-256 和 `cmp`；
- 默认签名的 v5 加密/解密回环（要求签名者可信），不签名的 v3、v4 回环，并验证旧版本号容器被拒绝；
- 错误密码和篡改 NKPR 必须认证失败，且不能产生目标明文；
- 检查 Hybrid keygen 不留下明文 `private.key`、PEM 内容或原子临时文件；
- hybrid 密文修改后必须认证失败，且不能产生目标明文；
- 使用错误 hybrid 私钥必须认证失败，且不能产生目标明文；
- 检查 `keys/private.key.enc` magic 为 `NKPR` 且权限为 `0600`；
- 检查默认菜单、交互式 Hybrid 密钥生成和 SHA-256 指纹；
- 检查交互加密自动创建权限为 `0700` 的 `encrypted/`，并把绝对路径输入正确映射为 `encrypted/<文件名>.nkem`；
- 检查交互解密自动创建权限为 `0700` 的 `plaintext/`，并把 `encrypted/<文件名>.nkem` 恢复为 `plaintext/<文件名>`；
- 对交互模式恢复的明文继续执行 SHA-256 和 `cmp`；
- 通过伪终端哨兵测试分别确认粘贴私钥和输入保护密码时关闭回显，且测试记录权限为 `0600`。

- 五语言资源和目录完整性、格式参数一致性、Locale/配置/命令行优先级、持久化、安全回退、非交互帮助及错误本地化。文档检查验证双语导航和相对链接。

测试材料随后删除。Android JVM 和真实 API 26/29/35/36 设备 instrumentation 在 CI 中执行；仅构建 test APK 不算设备测试通过。设备测试保留 JNI/SAF 集成覆盖，并验证语言切换、Activity 重建、进程重启、系统应用语言同步、无障碍、深色模式及字体放大。

## AFL++ fuzzing

```sh
make -C linux fuzz-build
```

该目标使用 `afl-clang-fast` 和 UBSan 构建：

- `core/fuzz/bin/fuzz_nkem`：仅解析 NKEM v3、v4 与 v5 header 及容器总长度；
- `core/fuzz/bin/fuzz_nkpr`：仅解析 NKPR v1 与 v2 的 header、参数与容器总长度；
- `core/fuzz/bin/fuzz_decrypt`：对输入执行完整解密，覆盖 X448 与 ML-KEM-1024 解封装、v4/v5 记录解包与头部 MAC、流式 AES-GCM 认证、v5 签名块与 Ed448 + ML-DSA-87 验签，以及原子输出提交与回滚；
- `core/fuzz/bin/fuzz_identity`：把不可信的公钥交给正式的公钥 PEM 解析器（两段或四段），恰好 4291 字节的输入另交给签名块使用的 NKID 身份解码器；被接受的身份必须能编码回相同字节。

四个 harness 都接受一个 `argv[1]` 文件路径。两个解析器 harness 拒绝超过 2 MiB 的输入，不执行密钥解封装、Argon2id、AES-GCM 或明文写出；`core/fuzz/seeds/` 中的解析器样本只是零填充的结构样本，不含密码、私钥或真实敏感数据，同时提供多个截断样本。`fuzz_decrypt` 与 `fuzz_identity` 的种子在每次构建时生成：一把一次性的明文 PEM 身份密钥，以及用它加密的真实 v3、v4 和签名的 v5 容器（包括空文件和 64 位接收方），因此变异能深入试解密、MAC、载荷认证和验签路径；该密钥不保护任何数据，也不会提交到仓库。具体 AFL 命令见 `core/fuzz/README.md`。

CI 在每个 PR 上对每个 harness 只跑 15 秒；[Fuzz workflow](.github/workflows/fuzz.yml) 每周日 18:00 UTC 对四个 harness 各跑一小时（也可在 Actions 页面手动运行 60–18000 秒），发现崩溃、挂起或 UBSan 报告即失败，AFL 输出保留 30 天。

## 检查更新

Android 和桌面 GUI 可以检查是否有新版本：「设置 > 关于」页（Android）或「设置」页（桌面）有「检查更新」按钮；自动检查默认开启，启动时每天最多检查一次，可在设置中关闭。发现新版本时提示版本号，并附上折叠的发布说明：只取界面语言对应的部分（中文界面取简体中文，其他取英文），按纯文本显示、不含可点击链接，展开后在限定高度内滚动；「前往下载」打开 GitHub Release 页面，由用户自己下载并按发布说明校验，App 不会自动下载或安装任何内容。可以「忽略此版本」，之后自动检查不再提示该版本。

检查只向固定地址 `https://api.github.com/repos/Shixiaoshi0417/NekoKEM/releases/latest` 发送一次 HTTPS GET，不附带密钥、指纹、文件或设置信息；响应超过 1 MiB、不是正式版本或版本号格式不符时视为失败，发布页地址由版本号拼出，不取自响应。GitHub 能看到请求的 IP 地址和时间。Android 为此增加了 INTERNET 权限，用系统 HTTPS；桌面由桥接库调用系统 curl（Windows `System32\curl.exe`，macOS/Linux `/usr/bin/curl`），Compose 和 SwiftUI 界面本身不发起网络请求。该请求失败时（例如同一 IP 的 GitHub 匿名 API 每小时额度用完），再向 `https://github.com/Shixiaoshi0417/NekoKEM/releases/latest` 发送一次 HTTPS HEAD，从重定向地址读出版本号，不跟随重定向；只接受本仓库正式版本 `vX.Y.Z` 的发布页地址。CLI 不检查更新。

## 指纹二维码

v5 的签名信任取决于你是否与对方核对过身份指纹。为了不再逐字比对 64 位十六进制，Android「密钥」页和桌面端的指纹结果都可以显示**指纹二维码**；Android 公钥通讯录里每位联系人都有「扫码核对」：扫描对方显示的二维码，与该联系人保存的指纹一致就标记为「已扫码核对指纹」，不一致会红字警告并清除之前的标记。

二维码内容是 `NEKOKEM-FP1:` 加 64 位大写十六进制指纹，只包含指纹，不包含公钥，因此扫码只能核对已保存的联系人，不能添加或替换密钥。Android 为扫码增加了 `CAMERA` 权限，只在点击「扫码核对」时申请，相机画面只在内存中识别、不保存；二维码由 ZXing 生成和识别，相机画面来自 CameraX，不依赖 Google Play 服务。桌面端只显示二维码，不使用摄像头。核对标记保存在 Android 联系人记录中，5.0.0 会忽略它，在 5.0.0 中修改备注会丢失该标记。

## 安全边界

- Hybrid 私钥现在使用口令保护，但安全性仍取决于用户选择足够强且唯一的密码，以及操作系统对进程内存、终端和文件的保护；
- 文件长度和所选算法等容器元数据不是机密；NKEM v4 还会暴露接收方数量（不暴露身份）；
- NKEM 不认证发送者：v4 的接收方共享文件密钥，任一接收方都能制作复用同一接收方列表的新文件，接收方列表不能证明发件人；
- v4 隐藏的是哪条记录属于哪把私钥，而不是某把私钥能否解开文件：能提交文件解密并看到结果的人，用原文件就能知道这一点；
- X448 与 ML-KEM 的组合及本项目的 KDF/AAD 绑定方式是实验性设计，不代表经过标准化的 hybrid KEM；
- 已进行项目内解析器 fuzz，但未经独立第三方审计或广泛互操作测试；
- 检查更新时 GitHub 能看到请求的 IP 地址和时间；不需要时可在设置中关闭自动检查；
- 实现不能替代成熟、经过审计的文件加密协议和密钥管理系统。

## 历史版本 v3.2.0

v3.2.0 引入五种界面语言、跟随系统选项和安全修复，并更换 Android 发布签名。该次迁移说明与历史构建记录见 [v3.2.0 更新日志](release/v3.2.0.md)；从 v3.2.0 升级至 v3.3.0 不需要再次卸载。

## 历史版本 v3.1.1

Android App 版本为 `3.1.1`，Core 版本保持 `3.1`，application ID 为
`com.shixiaoshi0417.nekokem`。Android 工程及构建说明见
[`android/README.md`](android/README.md)。App 版本 3.1.1 不改变
协议编号：默认文件容器仍为 **NKEM v3**，NKPR 格式保持不变。

v3.1.1 新增 Linux CLI 发行包、自动安装脚本和 GitHub Actions 构建流程，安装方法见 [Linux CLI 安装](#linux-cli-安装)。

Linux CLI 支持 `nekokem --version`。此发行补丁不改变 Core API、密码参数、
NKEM v3 或 NKPR 格式。

## Bug 反馈与功能建议

普通 Bug、兼容性问题和功能建议请统一通过
[GitHub Issues](https://github.com/Shixiaoshi0417/NekoKEM/issues) 提交。提交前请避免附加私钥、密码、明文敏感数据或其他个人信息。

## 安全声明与漏洞报告

NekoKEM 使用现代公开密码算法，但目前尚未经过独立的专业安全审计。暂不建议将其用于需要正式合规认证，或保护高价值、需要长期保密的数据。

安全漏洞请勿公开提交 GitHub Issue。请按照 [`SECURITY.md`](SECURITY.md) 的说明私下发送至
[shixiaoshi@shixiaoshi0417.com](mailto:shixiaoshi@shixiaoshi0417.com)。

## License

本项目采用 [Apache License 2.0](LICENSE) 开源许可证。
