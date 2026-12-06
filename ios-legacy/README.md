# iOS 12 旧版 IPA / iOS 12 legacy IPA

## 中文

旧版 IPA 给 iOS 12.2 到 15 的 iPhone 和 iPad 使用，例如停在 iOS 12 的 iPhone 5s、iPhone 6 和 iPad Air。主版 IPA（`ios/`）用 SwiftUI，最低 iOS 16；iOS 12 没有 SwiftUI、Combine 和 Swift 并发，所以旧版的界面用 UIKit 单独实现（`ios-legacy/Sources`），Rust bridge、C17 Core、文案（`strings.json`）、`Bridge.swift`、`Model.swift`、`Strings.swift`、`Keychain.swift` 以及文件位置（`ios/Sources/AppFiles.swift`）与主版共用。iOS 16 及更新的设备请使用主版。

旧版有文件、密钥、通讯录和设置四个标签页：

- 文件：选择文件后加密或解密；加密时选择接收方（我的公钥、通讯录联系人、临时添加的公钥文件），默认签名；可临时换用其他私钥解密；结果可分享，签名有效但签名者不在通讯录时可保存签名者。
- 密钥：选择我的私钥和公钥，分享公钥，显示指纹二维码，生成密钥，更改私钥密码。
- 通讯录：从文件或粘贴添加公钥并写备注；联系人页可扫码或手动核对指纹、用于加密、编辑备注、置顶和删除。
- 设置：语言、不签名加密、记录原文件名、只接受已签名文件，以及打开 Release 页面。

旧版不提供 4.x 密钥升级和导出给旧版本的功能，这两项请在其他平台完成。之后的新功能默认只加到主版。

### 安装

Release 资产 `NekoKEM-iOS-legacy-arm64-unsigned.ipa` 未签名。iOS 12 上可用 AltStore 等工具用自己的 Apple ID 重签安装（AltStore 要求 iOS 12.2 及以上）；免费账号签出的应用通常每 7 天需要续签。旧版与主版的 Bundle ID 相同，设备升级到 iOS 16 后安装主版会替换旧版并保留数据。

文件位置与主版相同：结果在 App 的「文稿」目录，在「文件」App 的「我的 iPhone › NekoKEM」中可见，也可在结果处直接分享；新密钥在「文稿/Keys」。

### 构建

与主版相同的环境（原生 Apple Silicon macOS、Xcode 27.1 或更新、Rust 1.99.0）。当前 Xcode 官方支持的最低部署目标是 iOS 15，但 `swiftc` 和链接器仍能生成 iOS 12.2 的可执行文件。从仓库根目录运行：

```sh
bash ios/scripts/build-openssl.sh "$PWD/ios-legacy/out/openssl" device 12.2
NEKOKEM_OPENSSL_PREFIX="$PWD/ios-legacy/out/openssl" bash ios/scripts/build-ipa.sh ios-legacy/out device legacy
```

输出为 `ios-legacy/out/NekoKEM-iOS-legacy-arm64-unsigned.ipa` 和 `ios-legacy-SHA256SUMS.txt`。OpenSSL、C17 Core 和 Rust bridge 都按 iOS 12.2 构建（bridge 用单独的 `target/ios-legacy` 目录），Core 使用比部署目标更新的系统接口时编译失败。脚本检查可执行文件和 bridge 的每个目标文件都以 iOS 12.2 为最低版本，并且不依赖 SwiftUI、Combine、Swift 并发库等 iOS 12 没有的库。

CI 的 `ios-legacy` 作业构建 IPA 和模拟器版，在 4.7 英寸 iPhone 模拟器上运行 `ios-legacy/scripts/simulator-check.sh`：bridge 自测、启动读取设置，再为每个页面截取浅色和深色截图。当前 Xcode 没有 iOS 12 模拟器，所以真机上的启动需要在 iOS 12 设备上确认。Release 的 `build-ios-legacy` 作业构建同一个 IPA 并纳入发布资产。

## English

The legacy IPA is for iPhone and iPad on iOS 12.2 to 15, such as the iPhone 5s, iPhone 6 and iPad Air that stay on iOS 12. The main IPA (`ios/`) uses SwiftUI and needs iOS 16; iOS 12 has no SwiftUI, Combine or Swift concurrency, so the legacy interface is written separately in UIKit (`ios-legacy/Sources`). The Rust bridge, the C17 Core, the strings (`strings.json`), `Bridge.swift`, `Model.swift`, `Strings.swift`, `Keychain.swift` and the file locations (`ios/Sources/AppFiles.swift`) are shared with the main app. Devices on iOS 16 or newer should use the main IPA.

The legacy app has Files, Keys, Contacts and Settings tabs:

- Files: choose a file, then encrypt or decrypt it. Encrypting asks for the recipients (my public key, saved contacts, public key files added for this file) and signs by default; another private key can be chosen to decrypt for now. Results can be shared, and a valid signer that is not in the contacts can be saved.
- Keys: choose my private and public keys, share the public key, show the fingerprint QR code, generate keys and change the private key password.
- Contacts: add a public key from a file or pasted text with a note. A contact's page verifies the fingerprint by scanning or by hand, uses the contact for encryption, edits the note, pins and deletes.
- Settings: language, encryption without signing, recording the original file name, accepting only signed files, and opening the release page.

The legacy app does not upgrade 4.x keys or export keys for older versions; do that on another platform. New features go to the main app by default.

### Installation

The release asset `NekoKEM-iOS-legacy-arm64-unsigned.ipa` is unsigned. On iOS 12, install it with a tool such as AltStore, which re-signs it with your Apple ID (AltStore needs iOS 12.2 or newer); an app signed with a free account usually needs renewing every 7 days. The legacy and main apps have the same bundle ID: after a device moves to iOS 16, installing the main app replaces the legacy one and keeps its data.

Files are where the main app keeps them: results in the app's Documents folder, which the Files app shows under On My iPhone › NekoKEM, or shared straight from the result; new keys in Documents/Keys.

### Building

The same setup as the main app (native Apple Silicon macOS, Xcode 27.1 or newer, Rust 1.99.0). Current Xcode officially supports deployment targets from iOS 15, but `swiftc` and the linker still produce iOS 12.2 executables. From the repository root:

```sh
bash ios/scripts/build-openssl.sh "$PWD/ios-legacy/out/openssl" device 12.2
NEKOKEM_OPENSSL_PREFIX="$PWD/ios-legacy/out/openssl" bash ios/scripts/build-ipa.sh ios-legacy/out device legacy
```

The output is `ios-legacy/out/NekoKEM-iOS-legacy-arm64-unsigned.ipa` with `ios-legacy-SHA256SUMS.txt`. OpenSSL, the C17 Core and the Rust bridge are all built for iOS 12.2 (the bridge in its own `target/ios-legacy` folder), and Core fails to compile if it calls a system interface newer than the deployment target. The script checks that the executable and every object of the bridge start at iOS 12.2, and that nothing needs a library iOS 12 lacks, such as SwiftUI, Combine or the Swift concurrency library.

The CI job `ios-legacy` builds the IPA and the simulator app and runs `ios-legacy/scripts/simulator-check.sh` on a 4.7-inch iPhone simulator: the bridge self-test, a start that reads the settings, and a light and a dark screenshot of every page. Current Xcode has no iOS 12 simulator, so starting on a real device has to be confirmed on iOS 12 hardware. The Release job `build-ios-legacy` builds the same IPA and adds it to the release assets.
