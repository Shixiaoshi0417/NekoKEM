# NekoKEM Android v6.1.0

<p align="center">
  <img src="../docs/icon-rounded.png" alt="NekoKEM App icon" width="160">
</p>

Android App 通过窄 JNI Bridge 调用可复用的 NekoKEM C17 Core。Kotlin 和
JNI 不实现或解析 X448、ML-KEM-1024、HKDF、AES-GCM、NKEM 或 NKPR。
Core 处理 NKEM v3 单接收方、NKEM v4 多接收方和带签名的 NKEM v5 文件容器；NKEM v1/v2 已不再支持。NKPR 是独立的
私钥容器，由 Core 处理：新身份密钥为带密钥承诺的 NKPR v3。旧版 NKPR v1、v2 只作为本机私钥读取：
本机的 v2 私钥在第一次用口令解锁后改写为 v3（密钥和口令不变），v1 通过“升级为身份密钥”变为 v3；
临时私钥是旧格式时在询问口令之前被拒绝，自己的旧私钥请用“导入加密私钥”导入。导入旧格式私钥时，输入口令之前先弹出说明，
只导入你自己从旧版导出的私钥：v2 私钥选“导入”，之后在有对应身份公钥时改写为 v3；v1 私钥选“升级”会在导入后立即升级为身份密钥
（需要设备上已有它的公钥，公钥和指纹会改变），选“不升级”则先显示 3 秒警告，再按旧格式导入。没有经过这一步确认的旧格式文件
（例如选择之后被换掉），导入时按应用私有副本判断并拒绝，不使用口令。

当前正式 App 版本为 `6.1.0`，Core 版本为 `6.0`，Android application ID
与 namespace 均为 `com.shixiaoshi0417.nekokem`。默认写入的协议容器为带签名的
**NKEM v5**；「设置 → 不签名加密（兼容旧版）」开启后写入 **NKEM v3**（单接收方）或 **NKEM v4**（多接收方）。容器版本与 App 版本号相互独立。

签名与验签都在 Core 中完成：加密前 App 询问私钥密码，用本机身份密钥签名；解密时把本机公钥和已保存的身份联系人作为可信签名者交给 Core，由 Core 判定“可信 / 签名有效但不在联系人中 / 未签名”，并强制执行「只接受已签名文件」。签名无效或不满足策略时不会写出明文。

v6.1.0 沿用 v3.2.0 发布签名，可直接覆盖升级。升级前建议导出公钥和加密 NKPR 私钥，验证备份并保存私钥密码。仅旧签名 v3.1.x 用户需要在完成备份后卸载重装；卸载会删除内部密钥。详见 [v6.0.0 中英双语更新日志](../release/v6.0.0.md)，历史签名迁移记录保留在 [v3.2.0](../release/v3.2.0.md)。

README 图标仅使用专用圆角展示图，Android launcher 继续使用现有方形白底图案。应用是未经独立专业安全审计的实验性工具，不应用于保护重要或敏感数据。

## 工具链

- Kotlin 2.4.21（AGP 内置 Kotlin）、Jetpack Compose 1.13、Material 3 Expressive（`material3` 1.5.0）
- MIUIX（`top.yukonga.miuix.kmp` 0.9.4：`miuix-ui`、`miuix-icons`、`miuix-preference`、`miuix-blur`）
- Android Gradle Plugin 9.5.3、Gradle 9.9.3（Kotlin DSL）、JDK 17 编译目标；运行 JVM 单元测试需要 JDK 21（miuix 以 Java 21 字节码发布）
- Android SDK Platform 37.1、Build Tools 36.0.0（`compileSdk 37.1`、`minSdk 26`、`targetSdk 36`）
- Android NDK r28c（`28.2.13676358`）、CMake、C17
- 仅 `arm64-v8a`
- Android arm64 OpenSSL 4.1.1 静态 `libcrypto.a`

不使用 Android 系统 OpenSSL。可复现构建脚本位于
`scripts/build-openssl-android.sh`。

## 私钥与口令

密钥只存放在 Android App 内部私有目录：

```text
context.filesDir/
└── keys/                 mode 0700
    ├── public.key
    └── private.nkpr.enc  mode 0600, NKPR
```

主页不保存口令，也不显示常驻口令输入框。生成密钥、检查私钥密码、导入
加密私钥和解密文件分别使用一次性对话框。生成时要求输入并确认非空口令；
其他操作只请求一次口令。对话框取消时不调用 Core。口令输入框声明为密码
键盘类型，关闭候选词与自动更正，并请求输入法不做个性化学习；输入法如何
遵守这些标志由输入法决定。

已有公钥或私钥时，“生成密钥”会先弹出确认框，说明替换后用旧公钥加密的
文件只能用旧私钥解密，并建议先导出备份加密私钥；确认后才调用
`nativeReplaceKeypairWithPassword`。未确认时调用的
`nativeGenerateKeypairWithPassword` 遇到已有密钥文件会直接失败，不会覆盖。

口令不写入文件、SharedPreferences 或日志。Compose 对话框状态使用临时
`ByteArray`，交给一次后台调用后立即清零；JNI 的 OpenSSL 缓冲区在每条返回
路径使用 `OPENSSL_clear_free()`。App 不建立持久解锁状态，不缓存口令或
明文 PEM。密码字段与输入法接口仍会暂时创建不可变 `String`，JVM/Compose/输入法的副本不能可靠清零；
应用不把这些字符串保存在 Compose 状态或 `rememberSaveable`，提交、取消与关闭时立即清空并清零自身持有的口令数组。
口令对话框单独启用 `FLAG_SECURE`，阻止系统截图和录屏；其他页面可正常截图，因此语言设备测试无需关闭保护。
这不能阻止恶意输入法或已被攻破的系统读取输入。

导入私钥时先选择 NKPR 文件，再请求口令。Core 在私有候选文件中验证格式和
口令，成功后先保存旧私钥的已同步副本，再用原子重命名替换，并在密钥目录
`fsync` 成功后才报告成功；同步失败时恢复旧私钥，连恢复也失败时保留该副本
供手动恢复，并显示“已保留恢复备份”提示。错误、取消或认证失败不会覆盖旧私钥。删除私钥前显示确认对话框。
删除私钥或整个密钥对时，同时删除导入中断后留在密钥目录中的私钥候选文件和恢复备份（无论新旧）；
无法安全删除的副本会让删除报告失败，而不是被静默保留。
密钥生成或替换中断时，Core 可能留下新私钥的暂存文件 `private.nkpr.enc.tmp.*`。未满 10 分钟的
暂存可能仍属于其他进程中的操作，删除时会保留；此时删除报告为“私钥已删除，但保留了暂存副本”，
不显示为完整删除。这类暂存会计入“已保留恢复备份”提示，App 不会自动删除它们。
同一进程的所有本机密钥变更共用互斥锁；Kotlin 的导入提交和删除操作也取得 Core 使用的
`keys/.nekokem-pair.lock`，与其他进程的生成、替换和删除串行执行。

本机保存的公钥与私钥始终属于同一密钥对。导入的私钥若与现有公钥不配对会被拒绝；
导入公钥会替换自己的公钥（他人的公钥请保存到公钥通讯录），因此需要先确认，
本机已有私钥时还需输入该私钥的口令，证明新公钥与之配对后才替换。
要改用另一对密钥，请先删除当前密钥对，再分别导入新的公钥和私钥。

导出的 `private.nkpr` 可直接用于桌面 GUI 和 CLI：各端按文件头识别 NKPR，
与扩展名无关。NekoKEM 5.2 及更早版本打不开 NKPR v3；要把私钥搬到旧版本，
用“导出给 5.2 及更早版本的私钥”，它在输入口令后写出同一口令保护的 NKPR v2
（4.x 密钥为 v1）副本，再选择保存位置，口令不会在选择期间保留。

## 公钥通讯录

侧边菜单的“公钥通讯录”支持导入接收方公钥、添加或编辑备注、删除条目。
加密页可选择已保存的公钥；“用于加密”也会返回文件页并选中对应条目。
备注可留空，最多 512 个字符。相同指纹只保存一个条目，重复导入时确认更新备注。
备注和文件名长度按 Unicode 字符计算（一个 emoji 计为一个字符）；原文件名会去除控制字符和
双向文本格式字符，最多保留 128 个字符。
列表显示原文件名和完整 SHA-256 指纹；备注仅用于查找，请通过可信渠道与接收方核对指纹。

通讯录与自己的默认密钥分开，保存在 `filesDir/public-key-contacts/`（`0700`）。
每条 `0600` JSON 记录包含版本、指纹、原文件名、备注和 Base64 编码的规范化公钥，
写入时同步文件并原子重命名，再同步目录。公钥先由现有 Core 校验和规范化，
不保存私钥或密码；不增加存储权限、备份或网络通信（App 唯一的网络请求是检查更新，见下文）。
每位联系人可「扫码核对」：扫描对方「密钥」页的指纹二维码，与保存的指纹一致时记录中写入 `verified`，
不一致时清除；相机权限只在扫码时申请，画面不保存。详见根目录 README 的「指纹二维码」。

记录在 App 重启后重新读取。选中的条目在连续加密及 Activity 重建后保持选择；
每次加密都从记录创建独立私有快照，通过 Core 重新解析并核对指纹，临时快照在操作后清理。
条目已删除、损坏、身份不符或权限异常时拒绝加密，用户需要显式重选或恢复默认公钥。
删除自己的默认密钥不会删除通讯录；取消操作和清理工作缓存也不会删除已保存条目。
卸载或清除 App 数据会删除通讯录，请保留原始公钥备份。

现有 API 26/29/35/36 设备测试覆盖备注持久化（包括进程重启）、去重、接收方解密、取消、
无效记录、指纹不符、链接与权限检查，以及真实 Compose 页面中的备注编辑、选择、
Activity 重建和删除。NKEM v3、NKPR 及其密码算法与参数保持不变。

### 多人加密

在“公钥通讯录”页面勾选“选为接收方”后，页面顶部显示已选人数，点击“加密给所选接收方”返回文件页；
勾选本身不会改变当前加密公钥，需显式点击按钮才生效。“清除选择”可取消全部勾选。
默认 1 至 64 位接收方共用一个带签名的 [NKEM v5](../docs/NKEM-v5.md) 文件；开启「不签名加密」后，
选择一位写出 NKEM v3，选择 2 至 64 位写出一个 [NKEM v4](../docs/NKEM-v4.md) 文件。
每位所选接收方都能用自己的私钥解密，其他人无法解密。文件页列出全部接收方及其完整指纹。

加密前按选择顺序为每位联系人创建并校验私有快照（与单人加密相同）；任何一位缺失、损坏或指纹不符时
不加密任何内容，已创建的快照立即删除，错误对话框指出该联系人，所选接收方保持不变，需由用户显式处理。
重复联系人或超过 64 位会被拒绝。JNI 的 `nativeEncryptFileSignedWithProgress()`（签名的 v5）和
`nativeEncryptFileMultiWithProgress()`（不签名的 v3/v4）只转换路径、口令、进度和取消，由 Core 校验每个公钥并写出
容器；解密自动识别 v3、v4 与 v5。NekoKEM v3.3.2 及更早版本无法打开 v4 文件，4.x 及更早版本无法打开 v5 文件。
API 26/29/35/36 设备测试覆盖两位联系人共享一个 v4 文件、各自解密、未选择的默认密钥无法解密、
联系人缺失时整体失败并清理快照、重复与超限拒绝，以及真实页面中的勾选、显式应用和清除选择。

## 预测性返回

App 启用 Android 预测性返回（`android:enableOnBackInvokedCallback="true"`）。在密钥管理、
公钥通讯录或设置页面侧滑返回时，当前页面跟随手指缩小、向内平移并显示圆角，
下方预览文件加密页；松手完成返回文件页，取消手势则页面复原。页面由底部导航栏切换
（与 LunexSU 相同的 Material 3 Expressive 短导航栏，文件、密钥、通讯录、设置四个标签）；
「关于」在设置页最下方，返回时回到设置。文件页不拦截返回，由系统显示返回桌面动画。
文件操作进行中不拦截返回，原有进度对话框行为不变。Android 14 及以上提供跟手进度；
Android 8–13 收到返回时直接回到文件页。MIUIX 界面在其他标签返回时同样回到文件页。

预览层只用于显示，不进入无障碍树。API 26/29/35/36 设备测试通过 Activity 的
`OnBackPressedDispatcher` 发送开始、进度、取消和完成事件，校验页面随进度缩放平移、
取消后复原、完成后回到文件页且 Activity 不结束，以及菜单关闭和无进度返回，
并保存一张手势进行中的截图。

## Storage Access Framework

文件选择使用 `OpenDocument`，输出使用 `CreateDocument`。Manifest 不申请
`READ_EXTERNAL_STORAGE`、`WRITE_EXTERNAL_STORAGE` 或管理外部存储权限。

`content://` URI 不能可靠转换为文件系统路径，因此 Android 层使用
`ContentResolver` 将输入流暂存到 App 私有目录：

```text
SAF content URI
    ↓ Android ContentResolver（只复制字节，不解析格式）
cacheDir/nekokem-pages/<页面>/nekokem-work/<操作>/*  mode 0600
    ↓ JNI 路径转换
nekokem_core
    ↓ 认证成功后
SAF output URI
```

每个页面（Activity 实例）有自己的缓存目录，每次操作再使用自己的子目录，
目录权限均为 `0700`；操作结束后只覆写并删除自己的暂存文件。旋转屏幕、
切换语言等重建 Activity 时，旧页面中已进入同步 JNI 调用的操作可能仍在运行：
新页面从不清理其他页面的目录；旧页面关闭时取消其操作，待最后一个后台调用
返回后才删除旧页面目录。打开页面时只清理不属于任何存活页面的目录（例如
上次进程或旧版本留下的文件）。

解密时，Core 完成 GCM 认证并原子提交私有暂存输出后，App 才请求输出文档
位置。密码错误、NKEM 认证失败或准备阶段取消不会创建明文目标；已选择输出位置后的失败或取消
会尽量恢复原内容，但提供方可能保留空目标，需手动删除。明文输入上限为 8 GiB；容器输入上限另加最大容器开销
（v3 为 1,716 字节，v4 为 156 + 1,672 × 接收方数，记录原文件名的 v5 为 10,228 + 1,672 × 接收方数，最多 64 位；上限按其中最大的 v5 计算），因此能加密
的文件一定能再导入解密。SAF provider 最终写入本身不具备跨 provider 的统一
原子提交保证。

加密建议名为原文件名加 `.nkem`。签名文件默认在签名块里记录原文件名，解密
时建议名直接使用它；设置「签名」里的「记录原文件名」可以关闭，关闭后的签名
文件不带文件名，NekoKEM 5.1 也能打开。没有记录文件名时，解密建议名移除末尾
`.nkem`；没有该后缀时使用 `decrypted_` 前缀。保存界面允许修改名称，并按恢复
后扩展名设置 MIME。

## 进度与取消

加解密在 `Dispatchers.IO` 后台协程运行。JNI 同步转发 Core 的
`processedBytes`、`totalBytes` 回调；Core 对 v3、v4、v5 的文件数据都以 64 KiB 分块处理。
UI 每 150 ms 至多更新一次，速度使用最近两秒的滑动平均，并显示百分比、
已处理/总大小、实时速度和预计剩余时间。

取消按钮通过原子标志使下一次 Core 回调返回 `false`。暂存复制和最终 SAF
提交也检查同一取消状态。Core、私有缓存和 SAF 各层均只在完整成功后提交；
取消或失败会清理部分输出和临时文件。成功状态显示总耗时与平均速度。

## JNI API

- `nativeGenerateKeypairWithPassword(publicPath, privatePath, password)`：已有密钥文件时失败，从不覆盖
- `nativeReplaceKeypairWithPassword(publicPath, privatePath, password)`：仅在用户确认替换后使用
- `nativeUpgradeToIdentityKeys(publicPath, privatePath, password)`：把 NekoKEM 4.x 密钥升级为身份密钥
- `nativeCheckPassword(privatePath, password)`
- `nativePrivateKeyFingerprint(privatePath, password)`
- `nativeHasPrivateKey(privatePath)`
- `nativeExportPublicKey(publicPath, outputPath)`、`nativeExportLegacyPublicKey(publicPath, outputPath)`
- `nativeAcquirePairLock(keyPath)` / `nativeReleasePairLock(descriptor)`、`nativeDeletePrivateKeyUnderPairLock(privatePath)`：持有目录锁时删除私钥
- `nativeGetFingerprint(publicPath)`、`nativePublicKeyLegacyFingerprint(publicPath)`、`nativePublicKeyCanVerify(publicPath)`
- `nativeEncryptFileSignedWithProgress(inputPath, outputPath, publicPaths, signKeyPath, password, originalName, callback)`：签名的 NKEM v5
- `nativeEncryptFileMultiWithProgress(inputPath, outputPath, publicPaths, callback)`：不签名的 NKEM v3/v4
- `nativeDecryptFileVerifiedWithProgress(...)`：解密 v3、v4、v5，由 Core 执行签名策略并返回签名状态、签名者指纹和原文件名
- `nativeEncryptFileWithProgress(inputPath, outputPath, publicPath, callback)`
- `nativeDecryptFileWithProgress(inputPath, outputPath, privatePath, password, callback)`
- 原有 `nativeEncryptFile()`、`nativeDecryptFile()` 兼容入口

JNI 只做路径、字符串、字节数组、回调和返回值转换；不解析 NKEM/NKPR，
也不实现密码算法。

## UI

密钥管理区提供生成、一次性口令检查、密钥导入导出和私钥删除。文件区提供
选择、加密和解密。App 重启后，私钥状态和公钥指纹直接从 `filesDir` 与 Core
重新读取，不依赖进程内缓存。

界面采用 Material 3 Expressive：表现力配色与弹簧动效、按下时圆角形变的按钮、
加密与解密等成对操作的按钮组（标签放不下一行时改为整宽纵向排列）、
删除操作使用错误色，进度对话框显示波浪进度条与加载指示器，切换页面时新页面淡入。
Compose 1.13（`material3` 1.5.0 所在的 BOM）需要 `compileSdk 37.1` 与 AGP 9.1 以上。

新安装默认使用 MIUIX 界面，可在「设置 → 界面风格」随时切回 Material 3 Expressive，选择立即生效并保存在本机。
MIUIX 界面每页使用可折叠的大标题，页面在悬浮的液态玻璃底栏下滚动：底栏对背后内容做模糊和透镜折射，
选中指示器可拖动并随手指形变，高光随设备倾斜移动。液态玻璃依赖 `RuntimeShader`，仅在 Android 13
及以上启用；`miuix-blur` 声明 `minSdk 33`，清单以 `tools:overrideLibrary` 合并，App 在更早的系统上
从不调用它，改为显示不透明的悬浮底栏。底栏组件取自 compose-miuix-ui v0.9.4 示例
（Apache-2.0，源自 Kyant0/AndroidLiquidGlass），位于 `ui/miuix/liquid`，保留原版权声明。
对话框两种风格共用，MIUIX 下按 MIUIX 配色显示。

## Android 16 目标版本

`targetSdk` 为 36（Android 16）。这一目标版本带来的行为变化对本 App 的影响如下：

- 边到边显示不再允许退出。App 从未退出边到边，界面已按系统栏留出内边距。
- 预测性返回默认启用，不再调用 `onBackPressed()`。App 已通过 `OnBackInvokedCallback`
  和 Compose `PredictiveBackHandler` 处理返回，未使用 `onBackPressed()` 或 `KEYCODE_BACK`。
- 在最短边 600dp 及以上的大屏上，系统忽略方向、可调整大小和宽高比限制。App 未声明这些限制，
  布局本身已按可用宽度排列。
- `elegantTextHeight` 被忽略。App 未设置该属性。

API 36 模拟器与 API 26/29/35 一起运行全部 JNI、SAF、语言和预测性返回设备测试，
并保存深色大字号与浅色小屏截图。

## 检查更新

设置 > 关于页的「检查更新」和默认开启的自动检查（启动时每天最多一次，设置中可关闭）只向 `https://api.github.com/repos/Shixiaoshi0417/NekoKEM/releases/latest` 发送一次 HTTPS GET，为此增加了 `INTERNET` 权限。请求使用系统 `HttpsURLConnection`，不跟随重定向，响应最多读取 1 MiB；只接受正式版本 `vX.Y.Z`，发布页地址由版本号拼出。API 请求失败时（例如同一 IP 的匿名额度用完），再向 `https://github.com/Shixiaoshi0417/NekoKEM/releases/latest` 发送一次 HTTPS HEAD，只从重定向地址读出版本号，同样不跟随重定向。提示框只链接到 GitHub Release 页面，不下载、不安装 APK；「忽略此版本」后自动检查不再提示该版本，手动检查仍会显示。设备测试用本地桩替换请求，不访问网络。

## 构建

在未跟踪的 `local.properties` 中配置 Android SDK，然后运行：

```sh
./gradlew assembleDebug
```

APK 输出到 `app/build/outputs/apk/debug/app-debug.apk`。Android CMake 不编译
`main.c` 或 `cli.c`。

正式 APK 使用 [Release 工作流](../.github/workflows/release.yml) 构建并校验现有签名；JVM、JNI/SAF 和 API 26/29/35/36 模拟器回归统一由 [CI 工作流](../.github/workflows/ci.yml) 执行。公开附件为 `app-release.apk`，使用 Release 顶层 `SHA256SUMS.txt` 校验；签名恢复包不作为公开附件。

## 审计后的存储与构建边界

启动后的后台清理仅删除 `keys/` 中本应用导入前缀 `nkem-pub-`、`nkem-prv-` 且超过 24 小时的
`.tmp` 常规文件（不跟随链接，要求本应用 UID 和单一硬链接）；`nkem-*-backup-` 恢复副本不会自动删除。
`cacheDir/nekokem-output-backups/` 中仅删除同样过期的本应用前缀空 `.tmp` 文件。
非空输出副本可能是进程崩溃后唯一保留的原文件，不能仅凭文件年龄判定安全删除；它们与恢复失败后标记为
`.recovery` 的副本一样保留并向用户提示。需要手动恢复时，在可访问应用私有数据的调试环境中检查这些目录，
先验证当前密钥/输出与备份，再恢复或移除；卸载、清除数据或系统回收缓存可能移除这些副本，不能作为长期备份。
本应用不清理其他前缀、链接或新文件。SAF 显示名与输出建议名共用控制字符、双向格式与零宽字符过滤规则，
输出的 `.nkem`、`decrypted_` 等扩展名规则保持不变。ContentResolver 的名称查询与文件工作都在后台线程执行。

SAF 输出失败或取消时会尽量恢复目标的原有内容。文档提供方可能在 `ACTION_CREATE_DOCUMENT` 中先创建空文档，
取消选择时本应用拿不到其 URI，无法删除该文档；写入失败后也可能保留空目标。请在提供方中手动删除不需要的空文档。
本应用不根据“内容为空”猜测文件归属并删除用户文档；恢复失败时保留私有副本并显示提示。

应用通过 Android 12 及以上的 `dataExtractionRules` 明确排除云备份和设备间迁移的所有数据域；
Android 11 及以下的 `fullBackupContent` 也排除全部数据，保留 `allowBackup=false`。
密钥和通讯录需要用户自行导出并验证备份。

发布构建启用 R8（`isMinifyEnabled=true`）。JNI 按 `NativeBridge` 的完整类/方法名导出符号，并通过字符串查找
`NativeProgressCallback.onProgress(JJ)Z`；[`proguard-rules.pro`](app/proguard-rules.pro) 保留 `NativeBridge`
的类名和 native 方法名、该接口方法及所有实现（包括 R8 为 Kotlin lambda 生成的类）的 `onProgress`。
CI 在 API 26/29/35 模拟器上先跑 Debug APK 的全部设备测试，再对 `minified` 构建重复
JNI、进度回调、取消、SAF、通讯录和界面阶段。`minified` 仅在 `-PnekokemEmulatorTest=true -PnekokemMinifiedTest=true`
时存在，沿用 Release 的 R8 配置和规则、不可调试、使用调试签名且只含 x86_64，从不发布。
它额外通过 [`proguard-device-tests.pro`](app/proguard-device-tests.pro) 防止 R8 删除或合并只被测试调用的应用代码，
但仍允许重命名，因此 JNI 与回调名称完全依赖发布用的规则。需要 `run-as` 或模拟器 root 的系统语言和截图阶段只在 Debug APK 上运行。
不改变现有无缓存 Release、独立 APK 构建/签名流程。
