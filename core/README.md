# NekoKEM Core Library

`libnekokem_core.a` 是 NekoKEM 的可复用 C17 Core。CLI、Android JNI 和
桌面桥接库（`desktop/bridge`）包含 `include/nekokem.h` 并链接该静态库；Core 不依赖
`main.c`，也不读取终端或显示交互菜单。

```sh
make core
```

Core 使用 OpenSSL EVP、NKEM v3（单接收方）、NKEM v4（多接收方）、带发送方签名的 NKEM v5 和 NKPR v1/v2；固定依赖为 OpenSSL 4.1.1。NKEM v3 使用独立的
32-byte HKDF salt；NKPR 作为独立私钥容器继续维护。

## 公共 API

原有函数成功返回 `1`、失败返回 `0`。路径和输出缓冲区由调用者拥有；
口令只在调用期间借用，Core 不会保存或释放调用者的口令缓冲区。

- `nekokem_generate_keypair()`：生成四段式身份公钥和受口令保护的 NKPR v3 私钥
  （其中的 X448 + ML-KEM-1024 用于加解密，见下文 v5 部分）。
- `nekokem_encrypt_file()`：写出不签名的 NKEM v3 Hybrid 文件；签名的 v5 见下文。
- `nekokem_decrypt_file()`：接受 NKEM v3、v4 与 v5，其他版本一律拒绝；v4 和 v5 尝试全部接收方记录
  （匹配后也不提前停止），验证头部 MAC 后才解密数据；v5 还要求两个签名都通过，但不应用签名策略。Hybrid 路径同时兼容 NKPR
  私钥和旧式明文 Hybrid PEM 私钥；NKPR v1、v2 私钥会被拒绝，见下文「旧格式私钥」。
  加密 PKCS#8 PEM（包括 NKPR 内嵌的加密 PEM）会非交互地拒绝；Core
  不调用 OpenSSL 的默认终端密码输入回调。
- `nekokem_encrypt_file_with_progress()`：与 `nekokem_encrypt_file()` 的 v3 加密协议完全相同，
  额外报告 `processed_bytes` 和 `total_bytes`。
- `nekokem_encrypt_file_multi_with_progress()`：为 2 至 `NEKOKEM_MAX_RECIPIENTS`（64）
  个公钥写出一个 NKEM v4 多接收方文件（见 [`docs/NKEM-v4.md`](../docs/NKEM-v4.md)），只有 1 个公钥时写出 v3。
  在创建输出前加载并校验全部公钥；空列表、超过上限、重复公钥或共用任一组件的公钥都会失败，
  不会跳过或替换任何接收方。
  进度、取消和原子提交与 v3 相同。
- `nekokem_decrypt_file_with_progress()`：解密 v3、v4、v5 时均按文件数据块报告进度。回调在调用线程同步执行，返回 `0` 请求取消。
- `nekokem_public_key_fingerprint()`：返回大写、冒号分隔的 SHA-256
  公钥指纹。调用者至少提供 `NEKOKEM_FINGERPRINT_STRING_SIZE` 字节。
- `nekokem_private_key_exists()`：只接受权限为 `0600`、结构有效的 NKPR
  常规文件；仅解析容器结构，不运行 Argon2id 或 AES-GCM。
- `nekokem_check_private_key_password()`：一次性解开并验证 NKPR 私钥，
  执行与解密相同的退化 X448 私钥检查，随后立即释放 X448/ML-KEM
  `EVP_PKEY`；不建立解锁会话、不保存口令。
- `nekokem_export_public_key()`：由 Core 验证 X448 与 ML-KEM-1024 公钥，
  再原子地重新序列化到目标文件。
- `nekokem_delete_private_key()`：删除指定的常规私钥文件和可识别的自有
  事务残留；目标不存在且没有未清理残留时也视为成功（返回 1），便于 UI 实现幂等删除。
  私钥已删除但保留了残留（例如可能仍属于其他操作的新鲜暂存）时返回
  `NEKOKEM_DELETE_RESIDUE_RETAINED`，调用方必须把它报告为未完整删除；失败返回 0。
- `nekokem_private_key_requires_password()`：供 UI 在调用解密 API 前决定
  是否显示口令输入框。

签名的 NKEM v5 与四段式身份密钥（X448、ML-KEM-1024、Ed448、ML-DSA-87，
私钥为 NKPR v3，旧密钥可能是 NKPR v2）见 [`docs/NKEM-v5.md`](../docs/NKEM-v5.md)：

- `nekokem_generate_keypair()` 与 `nekokem_replace_keypair()` 写出身份密钥；
  `nekokem_replace_keypair()` 会覆盖已有密钥，只应在用户明确确认后调用。
- `nekokem_upgrade_to_identity_keys()`：为 NKPR v1 密钥对补上 Ed448 与 ML-DSA-87，
  保留原 X448/ML-KEM-1024 密钥和口令，原子替换两个文件，私钥写为 NKPR v3。
- `nekokem_encrypt_file_v5_with_progress()`：默认为 1 至 64 位接收方写出签名的 v5；
  设置 `NEKOKEM_ENCRYPT_UNSIGNED` 时与 `nekokem_encrypt_file_multi_with_progress()`
  相同地写出 v3 或 v4。发送方密钥缺失或只有两段时报错，不会静默改为不签名。
- `nekokem_decrypt_file_verified_with_progress()`：解密 v3、v4、v5，并按
  `NekoKEMVerifyPolicy`（要求签名、只信任指定签名者）检查；全部检查通过后才提交输出。
- `nekokem_reencrypt_file_with_progress()`：用调用方的私钥按同样的策略解密并验证已加密
  文件，再用新的文件密钥为新的接收方列表加密（默认用同一把私钥签名，保留文件记录的原
  文件名）。正文的认证数据和签名都覆盖收件人条目，所以不能只改文件头。解密结果只在
  `work_directory`（默认输出所在目录）里以 `.nekokem-reencrypt-<随机>` 短暂存在，返回前
  删除；输出可以就是输入文件，原子替换。
- `nekokem_public_key_can_verify()`、`nekokem_public_key_legacy_fingerprint()`、
  `nekokem_export_legacy_public_key()`：判断公钥能否验证签名、计算只含两段加密分量的
  旧版指纹，以及导出 NekoKEM 4.x 可读的两段式公钥。

进度 API 使用 `NEKOKEM_OPERATION_SUCCESS`、`NEKOKEM_OPERATION_ERROR` 和
`NEKOKEM_OPERATION_CANCELLED`。v3、v4、v5 文件数据均以 64 KiB 流式处理；错误或取消
会中止并删除 Core 原子输出，不会提交部分密文或未认证明文。原有无回调 API
继续保持 `1/0` 返回约定。

Core 内部保留原子输出、GCM 认证后提交、共享秘密和 AES 密钥清零、
NKPR 明文 PEM 仅驻留内存、以及统一资源清理路径。v3 的 32-byte salt、
12-byte nonce、头部、X448 临时公钥和 ML-KEM 密文全部进入 GCM AAD。

导入的 X448 公钥和 NKEM 临时公钥必须是规范的 56-byte little-endian
编码（`u < 2^448 - 2^224 - 1`）。OpenSSL 会接受并约减的非规范编码在
Core 解析、导入和密钥交换前被拒绝；本应用生成的既有正常密钥不受影响。
v4 在密钥交换前直接识别小阶公钥，不使用 OpenSSL 提供方的错误原因码
判断容器是否损坏。

v4 的收件人不可关联性针对不持有相应私钥的非收件人。收件人可识别属于
自己的记录，并在不同文件中确认自己的参与；收件人数和文件长度始终可见。
它不提供发送者身份认证。

NKPR 解码将错误口令、损坏的认证数据、损坏或不支持的容器结构统一报告为
“私钥口令错误或 NKPR 数据损坏”，不附加 OpenSSL 的认证失败细节。
Argon2id 参数和 NKPR 格式保持不变。AES-GCM 不具备密钥承诺性；成功解开
一个容器不证明该容器只能由唯一口令或唯一保护密钥打开，也不保证不同
保护密钥下的明文一致。该限制保留在 NKPR v1 和 v2 中，以维持格式兼容性。

新密钥写为 NKPR v3（见 [`docs/key-commitment.md`](../docs/key-commitment.md)）：
Argon2id 输出经 HKDF-SHA512 分出 AES 密钥和 32 字节密钥承诺，承诺放在 salt
之后并进入 AAD。读取时先以常数时间比较承诺，不一致则不运行 AES-GCM，报告与
错误口令相同。NKPR v3 总是保存四段式身份密钥。

### 旧格式私钥

NKPR v1、v2 不带密钥承诺，别人写的这种文件可以被构造成能用多个口令打开。
所有解锁私钥的调用默认拒绝它们，并且在使用口令之前就拒绝；只有调用方声明
文件是本机自己的私钥时才接受：

- `NEKOKEM_VERIFY_LEGACY_PRIVATE_KEY`（解密策略）、`NEKOKEM_ENCRYPT_LEGACY_SENDER_KEY`
  （签名加密的发送方私钥）、`nekokem_check_private_key_password_flags()` 的
  `NEKOKEM_PRIVATE_KEY_LEGACY`。拒绝时返回 `NEKOKEM_ERROR_LEGACY_PRIVATE_KEY`。
  不带标志的 `nekokem_decrypt_file*()` 和 `nekokem_check_private_key_password()`
  一律拒绝旧格式。
- `nekokem_private_key_is_legacy()`：只看文件头判断是否为 NKPR v1、v2，供前端在
  询问口令之前解释规则。
- `nekokem_update_private_key_format()`：把密钥对重写为 NKPR v3，口令不变；v2
  保留原密钥，v1 先升级为身份密钥。已是 v3 时不做改动，但仍核对口令和配对。
- `nekokem_change_private_key_password()`：用旧口令打开身份私钥、核对配对后，把密钥对
  以新口令重写为 NKPR v3，密钥和指纹不变。旧格式规则同上；4.x 两段式密钥需先升级。
- `nekokem_export_private_key_legacy()`：把私钥以同一口令导出为 NekoKEM 5.2 及
  更早版本可读的 NKPR v2（两段式密钥为 v1）。
- 这两个函数和 `nekokem_internal_private_key_fingerprint()` 同样只在带
  `NEKOKEM_PRIVATE_KEY_LEGACY` 时打开 NKPR v1、v2，并在解密的同一份数据上判断，
  所以前端只看文件头的预检被换掉文件也绕不过去。

`nekokem_upgrade_to_identity_keys()` 只用于本机自己的私钥，接受 NKPR v1。

## 密钥文件与中断恢复

POSIX 上生成、替换和删除密钥使用所属目录的 `.nekokem-pair.lock`，每个
目录锁的竞争最多重试约 1 秒；锁文件不安全或超时的错误会给出具体路径。
替换前会检查多重硬链接
和 `.tmp.*` / `.bak.*` 残留并发出警告。与当前密钥同 inode 的残留可能使
私钥多链接检查失败，应先人工检查并清理或恢复配对密钥。

替换尽可能在改名之前才创建备份。回滚中任何一侧恢复失败就停止回滚，
尝试保留新的一对，并逐侧报告最终状态及旧备份位置，供人工恢复。
删除私钥会检查硬链接和残留，只清理可验证属于该路径的常规临时文件与
备份。符号链接、权限或类型不安全以及身份未知的残留会保留并提示人工
处理；其他路径的硬链接副本不由删除操作处理。POSIX 删除后同步父目录。
Windows 使用保留的文件句柄刷新数据并提交删除状态；Windows 没有受支持的
目录 `fsync`，因此不声称与 POSIX 相同的断电后目录元数据持久性。

## Android JNI 接入

Android CMake 直接编译 Core facade 和内部密码/文件模块。JNI 提供原有同步
入口和 `nativeEncryptFileWithProgress()`、`nativeDecryptFileWithProgress()`；
后两者只转发 Core 回调和取消状态，不实现密码或解析逻辑。

JNI 层只负责 Java/Kotlin 字符串、路径、口令临时缓冲区和返回值转换。
口令在同步 Core 调用结束后立即以 `OPENSSL_clear_free()` 清零释放。
