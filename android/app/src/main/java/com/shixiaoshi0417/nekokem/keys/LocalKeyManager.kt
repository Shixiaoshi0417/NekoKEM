package com.shixiaoshi0417.nekokem.keys

import android.annotation.SuppressLint
import android.content.Context
import android.system.Os
import android.system.OsConstants
import com.shixiaoshi0417.nekokem.nativecore.NativeBridge
import com.shixiaoshi0417.nekokem.nativecore.NativeProgressCallback
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The user's answer, before the password, for a private key to import in the
 * NKPR v1 or v2 format of NekoKEM 5.2 and earlier. Such a file can be built to
 * open under several passwords, so it is opened only after the user said it
 * is their own key; see docs/key-commitment.md.
 */
enum class LegacyImport {
    /** Not confirmed: an older-format file is refused before the password is used. */
    NONE,

    /** Confirmed as the user's own key; an NKPR v2 key is rewritten as NKPR v3 afterwards. */
    KEEP,

    /** Confirmed, and a NekoKEM 4.x key (NKPR v1) is upgraded to an identity key right away. */
    UPGRADE,
}

data class LocalKeyState(
    val privateKeyExists: Boolean,
    val fingerprint: String?,
    /** An identity key (four components): it signs and verifies signatures. */
    val canSign: Boolean = false,
    /** The X448 + ML-KEM-1024 fingerprint NekoKEM 4.x shows for this key. */
    val legacyFingerprint: String? = null,
)

/**
 * Core's report for one decryption. [trustedContact] is the index into the
 * trusted contact keys, or -1; [signedBySelf] means this device's own key.
 */
data class SignatureReport(
    val format: Int,
    val status: Int,
    val signerFingerprint: String?,
    val signedBySelf: Boolean = false,
    val trustedContact: Int = -1,
    /** The file name the sender recorded in a signed v5 file, if any. */
    val originalName: String? = null,
)

data class VerifiedDecryptionResult(val code: Int, val signature: SignatureReport?)

/** [signature] describes the input; [signed] whether the new file is signed. */
data class ReencryptionResult(val code: Int, val signature: SignatureReport?, val signed: Boolean = false)

class LocalKeyManager internal constructor(
    context: Context,
    private val keyGeneration: KeyGeneration,
) {
    constructor(context: Context) : this(context, NativeKeyGeneration)

    private val keysDirectory = File(context.filesDir, KEYS_DIRECTORY_NAME)
    private val publicKey = File(keysDirectory, PUBLIC_KEY_NAME)
    private val privateKey = File(keysDirectory, PRIVATE_KEY_NAME)

    fun readState(): LocalKeyState {
        val hasPublicKey = publicKey.isFile
        val canVerify = hasPublicKey && NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath)
        return LocalKeyState(
            privateKeyExists = NativeBridge.nativeHasPrivateKey(
                privateKey.absolutePath,
            ),
            fingerprint = if (hasPublicKey) {
                NativeBridge.nativeGetFingerprint(publicKey.absolutePath)
            } else {
                null
            },
            canSign = canVerify,
            legacyFingerprint = if (canVerify) {
                NativeBridge.nativePublicKeyLegacyFingerprint(publicKey.absolutePath)
            } else {
                null
            },
        )
    }

    /**
     * Adds signing keys to this device's NekoKEM 4.x key pair. Its encryption
     * keys and password stay the same. Takes ownership of [password].
     */
    fun upgradeToIdentityKeys(password: ByteArray): Int = keyMutationLock.withLock {
        try {
            when {
                password.isEmpty() -> NativeBridge.RESULT_INVALID_ARGUMENT
                NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath) -> RESULT_ALREADY_IDENTITY
                else -> {
                    val result = NativeBridge.nativeUpgradeToIdentityKeys(
                        publicKey.absolutePath,
                        privateKey.absolutePath,
                        password,
                    )
                    if (result != NativeBridge.RESULT_SUCCESS) {
                        result
                    } else if (!setAndVerifyRegularFileMode(publicKey, PRIVATE_FILE_MODE)) {
                        RESULT_STORAGE_ERROR
                    } else {
                        NativeBridge.RESULT_SUCCESS
                    }
                }
            }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        } finally {
            password.fill(0)
        }
    }

    /**
     * Protects this device's identity key pair with [newPassword]; the keys
     * and fingerprint stay the same. A 4.x key is upgraded first. Takes
     * ownership of both passwords.
     */
    fun changePassword(oldPassword: ByteArray, newPassword: ByteArray): Int = keyMutationLock.withLock {
        try {
            when {
                oldPassword.isEmpty() || newPassword.isEmpty() -> NativeBridge.RESULT_INVALID_ARGUMENT
                !NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath) -> NativeBridge.RESULT_INVALID_ARGUMENT
                else -> {
                    val result = NativeBridge.nativeChangePrivateKeyPassword(
                        publicKey.absolutePath,
                        privateKey.absolutePath,
                        oldPassword,
                        newPassword,
                    )
                    if (result != NativeBridge.RESULT_SUCCESS) {
                        result
                    } else if (!setAndVerifyRegularFileMode(publicKey, PRIVATE_FILE_MODE)) {
                        RESULT_STORAGE_ERROR
                    } else {
                        NativeBridge.RESULT_SUCCESS
                    }
                }
            }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        } finally {
            oldPassword.fill(0)
            newPassword.fill(0)
        }
    }

    /** Only the two encryption components, for recipients on NekoKEM 4.x. */
    fun exportLegacyPublicKey(output: File): Int = try {
        val result = NativeBridge.nativeExportLegacyPublicKey(
            publicKey.absolutePath,
            output.absolutePath,
        )
        if (result != NativeBridge.RESULT_SUCCESS) {
            result
        } else if (!setAndVerifyRegularFileMode(output, PRIVATE_FILE_MODE)) {
            clearAndDeleteRegularFile(output)
            RESULT_STORAGE_ERROR
        } else {
            NativeBridge.RESULT_SUCCESS
        }
    } catch (_: Exception) {
        clearAndDeleteRegularFile(output)
        RESULT_STORAGE_ERROR
    }

    fun publicKeyCanVerify(input: File): Boolean = try {
        NativeBridge.nativePublicKeyCanVerify(input.absolutePath)
    } catch (_: Exception) {
        false
    }

    fun publicKeyLegacyFingerprint(input: File): String? = try {
        NativeBridge.nativePublicKeyLegacyFingerprint(input.absolutePath)
    } catch (_: Exception) {
        null
    }

    /** Whether either key file exists, valid or not; generation never replaces one. */
    fun hasKeyFiles(): Boolean = publicKey.exists() || privateKey.exists()

    /**
     * Takes ownership of [password] and clears it before returning. Existing
     * key files are replaced only with [replace], after the user confirmed it.
     */
    fun generateKeypair(password: ByteArray, replace: Boolean = false): Int =
        keyMutationLock.withLock { generateKeypairLocked(password, replace) }

    private fun generateKeypairLocked(password: ByteArray, replace: Boolean): Int = try {
        if (password.isEmpty()) {
            NativeBridge.RESULT_INVALID_ARGUMENT
        } else if (!preparePrivateDirectory(keysDirectory)) {
            RESULT_STORAGE_ERROR
        } else {
            val result = keyGeneration.generate(
                publicKey.absolutePath,
                privateKey.absolutePath,
                password,
                replace,
            )
            if (result != NativeBridge.RESULT_SUCCESS) {
                result
            } else if (!setAndVerifyRegularFileMode(publicKey, PRIVATE_FILE_MODE) ||
                !keyGeneration.hasPrivateKey(privateKey.absolutePath)
            ) {
                // Core has already committed both files and removed its backups.
                // A failed post-check must not destroy the committed private key.
                RESULT_STORAGE_ERROR
            } else {
                NativeBridge.RESULT_SUCCESS
            }
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        password.fill(0)
    }

    /** One-shot validation; no password or unlocked key is retained. */
    fun checkPassword(password: ByteArray): Int = try {
        if (password.isEmpty()) {
            NativeBridge.RESULT_INVALID_ARGUMENT
        } else {
            NativeBridge.nativeCheckPassword(
                privateKey.absolutePath,
                password,
            ).also { if (it == NativeBridge.RESULT_SUCCESS) updateOwnKeyFormat(password) }
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        password.fill(0)
    }

    fun encryptFile(input: File, output: File): Int = try {
        NativeBridge.nativeEncryptFile(
            input.absolutePath,
            output.absolutePath,
            publicKey.absolutePath,
        )
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    }

    fun encryptFile(
        input: File,
        output: File,
        progress: NativeProgressCallback,
    ): Int = encryptFile(input, output, null, progress)

    /**
     * With [signingPassword] the file is NKEM v5 signed with this device's
     * identity key; without it, unsigned NKEM v3. Takes ownership of
     * [signingPassword] and clears it before returning. A signed file also
     * records [originalName] so decryption can restore it.
     */
    fun encryptFile(
        input: File,
        output: File,
        temporaryKey: TemporaryPublicKey?,
        progress: NativeProgressCallback,
        signingPassword: ByteArray? = null,
        originalName: String? = null,
    ): Int = try {
        val currentFingerprint = temporaryKey?.let { publicKeyFingerprint(it.file) }
        val recipient = (temporaryKey?.file ?: publicKey).absolutePath
        if (temporaryKey != null && currentFingerprint != temporaryKey.fingerprint) {
            RESULT_FINGERPRINT_MISMATCH
        } else if (signingPassword != null) {
            encryptSigned(input, output, arrayOf(recipient), signingPassword, progress, originalName)
        } else NativeBridge.nativeEncryptFileWithProgress(
            input.absolutePath,
            output.absolutePath,
            recipient,
            progress,
        )
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        signingPassword?.fill(0)
    }

    private fun encryptSigned(
        input: File,
        output: File,
        recipients: Array<String>,
        password: ByteArray,
        progress: NativeProgressCallback,
        originalName: String?,
    ): Int = if (password.isEmpty()) {
        NativeBridge.RESULT_INVALID_ARGUMENT
    } else if (!NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath)) {
        // A 4.x key cannot sign; the user upgrades it or turns signing off.
        RESULT_SIGNING_KEY_LEGACY
    } else {
        NativeBridge.nativeEncryptFileSignedWithProgress(
            input.absolutePath,
            output.absolutePath,
            recipients,
            privateKey.absolutePath,
            password,
            originalName?.toByteArray(Charsets.UTF_8),
            progress,
        ).also { if (it == NativeBridge.RESULT_SUCCESS) updateOwnKeyFormat(password) }
    }

    /**
     * Encrypts once for saved-contact snapshots: one key keeps writing NKEM v3,
     * several share one NKEM v4 file. Every snapshot must still have the
     * fingerprint confirmed when it was staged; none is skipped or replaced.
     */
    fun encryptFileForRecipients(
        input: File,
        output: File,
        keys: List<TemporaryPublicKey>,
        progress: NativeProgressCallback,
        signingPassword: ByteArray? = null,
        originalName: String? = null,
    ): Int = try {
        when {
            keys.isEmpty() || keys.size > NativeBridge.MAX_RECIPIENTS ||
                keys.map { it.fingerprint }.toSet().size != keys.size -> NativeBridge.RESULT_INVALID_ARGUMENT
            keys.size == 1 -> encryptFile(input, output, keys.single(), progress, signingPassword?.copyOf(), originalName)
            keys.any { publicKeyFingerprint(it.file) != it.fingerprint } -> RESULT_FINGERPRINT_MISMATCH
            signingPassword != null -> encryptSigned(
                input,
                output,
                keys.map { it.file.absolutePath }.toTypedArray(),
                signingPassword,
                progress,
                originalName,
            )
            else -> NativeBridge.nativeEncryptFileMultiWithProgress(
                input.absolutePath,
                output.absolutePath,
                keys.map { it.file.absolutePath }.toTypedArray(),
                progress,
            )
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        signingPassword?.fill(0)
    }

    /**
     * Encrypts once for what the user ticked: this device's own public key
     * (first, when [includeOwn]) and the given snapshots, which must keep the
     * fingerprints confirmed when they were staged. A key listed twice, or
     * nothing at all, is refused; no recipient is skipped or replaced.
     */
    fun encryptFileForSelection(
        input: File,
        output: File,
        includeOwn: Boolean,
        keys: List<TemporaryPublicKey>,
        progress: NativeProgressCallback,
        signingPassword: ByteArray? = null,
        originalName: String? = null,
    ): Int = try {
        if (!includeOwn) {
            encryptFileForRecipients(input, output, keys, progress, signingPassword?.copyOf(), originalName)
        } else {
            val own = publicKeyFingerprint(publicKey)
            val recipients = listOf(publicKey.absolutePath) + keys.map { it.file.absolutePath }
            when {
                own == null -> RESULT_STORAGE_ERROR
                recipients.size > NativeBridge.MAX_RECIPIENTS ||
                    (listOf(own) + keys.map { it.fingerprint }).toSet().size != recipients.size -> NativeBridge.RESULT_INVALID_ARGUMENT
                keys.isEmpty() -> encryptFile(input, output, null, progress, signingPassword?.copyOf(), originalName)
                keys.any { publicKeyFingerprint(it.file) != it.fingerprint } -> RESULT_FINGERPRINT_MISMATCH
                signingPassword != null -> encryptSigned(input, output, recipients.toTypedArray(), signingPassword, progress, originalName)
                else -> NativeBridge.nativeEncryptFileMultiWithProgress(
                    input.absolutePath,
                    output.absolutePath,
                    recipients.toTypedArray(),
                    progress,
                )
            }
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        signingPassword?.fill(0)
    }

    /** Takes ownership of [password] and clears it before returning. */
    fun decryptFile(input: File, output: File, password: ByteArray): Int = try {
        if (password.isEmpty()) {
            NativeBridge.RESULT_INVALID_ARGUMENT
        } else {
            NativeBridge.nativeDecryptFile(
                input.absolutePath,
                output.absolutePath,
                privateKey.absolutePath,
                password,
            ).also { if (it == NativeBridge.RESULT_SUCCESS) updateOwnKeyFormat(password) }
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        password.fill(0)
    }

    /** Takes ownership of [password] and clears it before returning. */
    fun decryptFile(
        input: File,
        output: File,
        password: ByteArray,
        progress: NativeProgressCallback,
    ): Int = decryptFile(input, output, null, password, progress)

    /**
     * Takes ownership of [password]. A temporary NKPR is revalidated by Core
     * immediately before use and must retain the fingerprint confirmed when
     * it was selected.
     */
    fun decryptFile(
        input: File,
        output: File,
        temporaryKey: TemporaryPrivateKey?,
        password: ByteArray,
        progress: NativeProgressCallback,
    ): Int = try {
        if (password.isEmpty()) {
            NativeBridge.RESULT_INVALID_ARGUMENT
        } else {
            val selectedPath = temporaryKey?.file ?: privateKey
            val currentFingerprint = if (temporaryKey == null) {
                null
            } else {
                NativeBridge.nativePrivateKeyFingerprint(
                    selectedPath.absolutePath,
                    password,
                    false,
                )
            }
            when {
                temporaryKey != null && currentFingerprint == null ->
                    NativeBridge.RESULT_CORE_ERROR
                temporaryKey != null &&
                    currentFingerprint != temporaryKey.fingerprint ->
                    RESULT_FINGERPRINT_MISMATCH
                else -> signatureCode(
                    NativeBridge.nativeDecryptFileWithProgress(
                        input.absolutePath,
                        output.absolutePath,
                        selectedPath.absolutePath,
                        password,
                        temporaryKey == null,
                        progress,
                    ),
                ).also {
                    if (it == NativeBridge.RESULT_SUCCESS && temporaryKey == null) {
                        updateOwnKeyFormat(password)
                    }
                }
            }
        }
    } catch (_: Exception) {
        RESULT_STORAGE_ERROR
    } finally {
        password.fill(0)
    }

    /**
     * Decrypts with Core's signature verification. This device's own identity
     * key and [trustedKeys] (saved contacts) are trusted signers; Core decides
     * the status. Takes ownership of [password].
     */
    fun decryptFileVerified(
        input: File,
        output: File,
        temporaryKey: TemporaryPrivateKey?,
        password: ByteArray,
        progress: NativeProgressCallback,
        trustedKeys: List<File> = emptyList(),
        requireSignature: Boolean = false,
    ): VerifiedDecryptionResult = try {
        if (password.isEmpty()) {
            VerifiedDecryptionResult(NativeBridge.RESULT_INVALID_ARGUMENT, null)
        } else {
            val selectedPath = temporaryKey?.file ?: privateKey
            val currentFingerprint = temporaryKey?.let {
                NativeBridge.nativePrivateKeyFingerprint(selectedPath.absolutePath, password, false)
            }
            when {
                temporaryKey != null && currentFingerprint == null ->
                    VerifiedDecryptionResult(NativeBridge.RESULT_CORE_ERROR, null)
                temporaryKey != null && currentFingerprint != temporaryKey.fingerprint ->
                    VerifiedDecryptionResult(RESULT_FINGERPRINT_MISMATCH, null)
                // Room is kept for this device's own key; Core enforces the same limit.
                trustedKeys.size >= NativeBridge.MAX_TRUSTED_SIGNERS ->
                    VerifiedDecryptionResult(NativeBridge.RESULT_INVALID_ARGUMENT, null)
                else -> {
                    val own = publicKey.isFile && NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath)
                    val trusted = (if (own) listOf(publicKey) else emptyList()) + trustedKeys
                    val report = IntArray(3)
                    val signer = arrayOfNulls<String>(1)
                    val originalName = arrayOfNulls<ByteArray>(1)
                    val code = NativeBridge.nativeDecryptFileVerifiedWithProgress(
                        input.absolutePath,
                        output.absolutePath,
                        selectedPath.absolutePath,
                        password,
                        temporaryKey == null,
                        trusted.map { it.absolutePath }.toTypedArray(),
                        requireSignature,
                        null,
                        report,
                        signer,
                        originalName,
                        progress,
                    )
                    if (code != NativeBridge.RESULT_SUCCESS) {
                        VerifiedDecryptionResult(signatureCode(code), null)
                    } else {
                        if (temporaryKey == null) updateOwnKeyFormat(password)
                        val index = report[2]
                        VerifiedDecryptionResult(
                            code,
                            SignatureReport(
                                format = report[0],
                                status = report[1],
                                signerFingerprint = signer[0],
                                signedBySelf = own && index == 0,
                                trustedContact = if (index < 0 || (own && index == 0)) -1 else index - if (own) 1 else 0,
                                originalName = originalName[0]?.toString(Charsets.UTF_8),
                            ),
                        )
                    }
                }
            }
        }
    } catch (_: Exception) {
        VerifiedDecryptionResult(RESULT_STORAGE_ERROR, null)
    } finally {
        password.fill(0)
    }

    /**
     * Encrypts an existing container again for what the user ticked, as
     * [encryptFileForSelection] does, after Core opened it with this device's
     * own key under the same signature policy as [decryptFileVerified]. The
     * new file is signed with the same key unless [unsigned]; the decrypted
     * data only exists in [workDirectory] during the call. Takes ownership of
     * [password].
     */
    fun reencryptFileForSelection(
        input: File,
        output: File,
        includeOwn: Boolean,
        keys: List<TemporaryPublicKey>,
        password: ByteArray,
        progress: NativeProgressCallback,
        workDirectory: File,
        trustedKeys: List<File> = emptyList(),
        requireSignature: Boolean = false,
        unsigned: Boolean = false,
        recordName: Boolean = true,
    ): ReencryptionResult = try {
        val own = if (includeOwn) publicKeyFingerprint(publicKey) else null
        val recipients = (if (includeOwn) listOf(publicKey.absolutePath) else emptyList()) +
            keys.map { it.file.absolutePath }
        val fingerprints = listOfNotNull(own) + keys.map { it.fingerprint }
        val canSign = publicKey.isFile && NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath)
        when {
            password.isEmpty() || recipients.isEmpty() ||
                recipients.size > NativeBridge.MAX_RECIPIENTS ||
                trustedKeys.size >= NativeBridge.MAX_TRUSTED_SIGNERS ->
                ReencryptionResult(NativeBridge.RESULT_INVALID_ARGUMENT, null)
            includeOwn && own == null -> ReencryptionResult(RESULT_STORAGE_ERROR, null)
            fingerprints.toSet().size != recipients.size ->
                ReencryptionResult(NativeBridge.RESULT_INVALID_ARGUMENT, null)
            keys.any { publicKeyFingerprint(it.file) != it.fingerprint } ->
                ReencryptionResult(RESULT_FINGERPRINT_MISMATCH, null)
            // A 4.x key cannot sign; the user upgrades it or turns signing off.
            !unsigned && !canSign -> ReencryptionResult(RESULT_SIGNING_KEY_LEGACY, null)
            else -> {
                val trusted = (if (canSign) listOf(publicKey) else emptyList()) + trustedKeys
                val report = IntArray(4)
                val signer = arrayOfNulls<String>(1)
                val code = NativeBridge.nativeReencryptFileWithProgress(
                    input.absolutePath,
                    output.absolutePath,
                    recipients.toTypedArray(),
                    privateKey.absolutePath,
                    password,
                    trusted.map { it.absolutePath }.toTypedArray(),
                    requireSignature,
                    unsigned,
                    !recordName,
                    workDirectory.absolutePath,
                    report,
                    signer,
                    progress,
                )
                if (code != NativeBridge.RESULT_SUCCESS) {
                    ReencryptionResult(signatureCode(code), null)
                } else {
                    updateOwnKeyFormat(password)
                    val index = report[2]
                    ReencryptionResult(
                        code,
                        SignatureReport(
                            format = report[0],
                            status = report[1],
                            signerFingerprint = signer[0],
                            signedBySelf = canSign && index == 0,
                            trustedContact = if (index < 0 || (canSign && index == 0)) -1 else index - if (canSign) 1 else 0,
                        ),
                        signed = report[3] == 5,
                    )
                }
            }
        }
    } catch (_: Exception) {
        ReencryptionResult(RESULT_STORAGE_ERROR, null)
    } finally {
        password.fill(0)
    }

    /** Core validates and serializes a SAF public-key candidate canonically. */
    fun normalizePublicKey(input: File, output: File): Int = try {
        NativeBridge.nativeExportPublicKey(
            input.absolutePath,
            output.absolutePath,
        )
    } catch (_: Exception) {
        clearAndDeleteRegularFile(output)
        RESULT_STORAGE_ERROR
    }

    fun publicKeyFingerprint(input: File): String? = try {
        NativeBridge.nativePublicKeyFingerprint(input.absolutePath)
    } catch (_: Exception) {
        null
    }

    /**
     * Takes ownership of [password] and never retains an unlocked key. [input]
     * is a key from outside this device, so an NKPR v1 or v2 file is refused
     * before the password is used (null); see [privateKeyIsLegacy].
     */
    fun privateKeyFingerprint(
        input: File,
        password: ByteArray,
    ): String? = try {
        if (password.isEmpty()) {
            null
        } else {
            NativeBridge.nativePrivateKeyFingerprint(
                input.absolutePath,
                password,
                false,
            )
        }
    } catch (_: Exception) {
        null
    } finally {
        password.fill(0)
    }

    /** Core validates and re-serializes the Hybrid public key. */
    fun exportPublicKey(output: File): Int = try {
        val result = NativeBridge.nativeExportPublicKey(
            publicKey.absolutePath,
            output.absolutePath,
        )
        if (result != NativeBridge.RESULT_SUCCESS) {
            result
        } else if (!setAndVerifyRegularFileMode(output, PRIVATE_FILE_MODE)) {
            clearAndDeleteRegularFile(output)
            RESULT_STORAGE_ERROR
        } else {
            NativeBridge.RESULT_SUCCESS
        }
    } catch (_: Exception) {
        clearAndDeleteRegularFile(output)
        RESULT_STORAGE_ERROR
    }

    /**
     * NKPR v1 or v2 by the header alone; no password is used. Only explains the
     * rule early: Core refuses a legacy key that is not the device's own on
     * every unlock anyway, so false when the library is unavailable is safe.
     */
    fun privateKeyIsLegacy(input: File): Boolean = try {
        NativeBridge.nativePrivateKeyIsLegacy(input.absolutePath)
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }

    /**
     * After this device's own key was unlocked with [password]: an NKPR v2
     * identity key is rewritten as NKPR v3 with the same keys and password,
     * so it gains the key commitment. A NekoKEM 4.x key (NKPR v1) waits for
     * the explicit identity upgrade, which changes its public key. Best
     * effort: the key stays usable as it was when this fails. Does not clear
     * [password].
     */
    private fun updateOwnKeyFormat(password: ByteArray) {
        try {
            keyMutationLock.withLock {
                if (NativeBridge.nativePrivateKeyIsLegacy(privateKey.absolutePath) &&
                    NativeBridge.nativePublicKeyCanVerify(publicKey.absolutePath) &&
                    NativeBridge.nativeUpdatePrivateKeyFormat(
                        publicKey.absolutePath,
                        privateKey.absolutePath,
                        password,
                    ) == NativeBridge.RESULT_SUCCESS
                ) {
                    setAndVerifyRegularFileMode(publicKey, PRIVATE_FILE_MODE)
                }
            }
        } catch (_: Exception) {
            // The own key keeps working in its older format.
        }
    }

    /**
     * This device's private key in the format NekoKEM 5.2 and earlier read
     * (NKPR v2, or v1 for a 4.x key), with the same password. Takes ownership
     * of [password].
     */
    fun exportLegacyPrivateKey(output: File, password: ByteArray): Int = try {
        if (password.isEmpty()) {
            NativeBridge.RESULT_INVALID_ARGUMENT
        } else {
            val result = NativeBridge.nativeExportPrivateKeyLegacy(
                privateKey.absolutePath,
                password,
                output.absolutePath,
            )
            if (result != NativeBridge.RESULT_SUCCESS) {
                clearAndDeleteRegularFile(output)
                result
            } else if (!setAndVerifyRegularFileMode(output, PRIVATE_FILE_MODE)) {
                clearAndDeleteRegularFile(output)
                RESULT_STORAGE_ERROR
            } else {
                NativeBridge.RESULT_SUCCESS
            }
        }
    } catch (_: Exception) {
        clearAndDeleteRegularFile(output)
        RESULT_STORAGE_ERROR
    } finally {
        password.fill(0)
    }

    /** Copies only the structurally valid encrypted NKPR container. */
    fun exportEncryptedPrivateKey(output: File): Int = try {
        if (!NativeBridge.nativeHasPrivateKey(privateKey.absolutePath)) {
            NativeBridge.RESULT_CORE_ERROR
        } else if (!copySensitiveRegularFile(privateKey, output)) {
            RESULT_STORAGE_ERROR
        } else {
            NativeBridge.RESULT_SUCCESS
        }
    } catch (_: Exception) {
        clearAndDeleteRegularFile(output)
        RESULT_STORAGE_ERROR
    }

    /**
     * Core parses the staged public key and writes a canonical candidate.
     * The candidate replaces the live key only after validation succeeds.
     * While a private key exists, the public key must belong to it:
     * [privateKeyPassword] unlocks the private key to prove that. Takes
     * ownership of [privateKeyPassword] and clears it before returning.
     */
    fun importPublicKey(input: File, privateKeyPassword: ByteArray? = null): Int =
        importPublicKeyDetailed(input, privateKeyPassword).code

    fun importPublicKeyDetailed(
        input: File,
        privateKeyPassword: ByteArray? = null,
    ): PublicKeyImportResult = keyMutationLock.withLock {
        try {
            withPairDirectoryLock { importPublicKeyDetailedLocked(input, privateKeyPassword) }
        } catch (_: Exception) {
            privateKeyPassword?.fill(0)
            PublicKeyImportResult(
                RESULT_STORAGE_ERROR, null, null, NativeBridge.RESULT_CORE_ERROR,
                NativeBridge.RESULT_CORE_ERROR, RESULT_PUBLIC_KEY_PERMISSION_FAILED,
                RESULT_PUBLIC_KEY_COMMIT_FAILED, null,
            )
        }
    }

    private fun importPublicKeyDetailedLocked(
        input: File,
        privateKeyPassword: ByteArray?,
    ): PublicKeyImportResult {
        var candidate: File? = null
        var stagedInput: PublicKeyFileRecord? = null
        var normalizedCandidate: PublicKeyFileRecord? = null
        var coreParseResult = NativeBridge.RESULT_CORE_ERROR
        var coreNormalizeResult = NativeBridge.RESULT_CORE_ERROR
        var permissionResult = RESULT_PUBLIC_KEY_PERMISSION_FAILED
        var commitResult = RESULT_PUBLIC_KEY_COMMIT_FAILED
        var commitErrno: Int? = null
        var result = RESULT_STORAGE_ERROR

        try {
            if (!preparePrivateDirectory(keysDirectory)) {
                result = RESULT_STORAGE_ERROR
            } else {
                stagedInput = publicKeyFileRecord(input)
                val inputFingerprint = publicKeyFingerprint(input)
                // Unlocking the private key costs a KDF: only for a parsed key.
                val pairing = if (stagedInput == null || inputFingerprint == null) {
                    NativeBridge.RESULT_SUCCESS
                } else {
                    checkPublicKeyPairing(inputFingerprint, privateKeyPassword)
                }
                if (stagedInput == null || inputFingerprint == null) {
                    result = RESULT_PUBLIC_KEY_PARSE_FAILED
                } else if (pairing != NativeBridge.RESULT_SUCCESS) {
                    coreParseResult = NativeBridge.RESULT_SUCCESS
                    result = pairing
                } else {
                    coreParseResult = NativeBridge.RESULT_SUCCESS
                    candidate = createPrivateCandidatePath(
                        PUBLIC_IMPORT_PREFIX,
                    )
                    coreNormalizeResult = NativeBridge.nativeExportPublicKey(
                        input.absolutePath,
                        candidate.absolutePath,
                    )
                    if (coreNormalizeResult != NativeBridge.RESULT_SUCCESS) {
                        result = RESULT_PUBLIC_KEY_NORMALIZE_FAILED
                    } else {
                        normalizedCandidate = publicKeyFileRecord(candidate)
                        val normalizedFingerprint = publicKeyFingerprint(candidate)
                        if (normalizedCandidate == null ||
                            normalizedFingerprint == null ||
                            normalizedFingerprint != inputFingerprint
                        ) {
                            result = RESULT_PUBLIC_KEY_INTEGRITY_FAILED
                        } else if (!setAndVerifyRegularFileMode(
                                candidate,
                                PRIVATE_FILE_MODE,
                            )
                        ) {
                            result = RESULT_PUBLIC_KEY_PERMISSION_FAILED
                        } else {
                            permissionResult = NativeBridge.RESULT_SUCCESS
                            val commit = commitPublicKeyCandidate(candidate)
                            candidate = null
                            commitResult = commit.code
                            commitErrno = commit.errno
                            result = commit.code
                        }
                    }
                }
            }
        } catch (error: android.system.ErrnoException) {
            commitErrno = error.errno
            result = RESULT_PUBLIC_KEY_COMMIT_FAILED
        } catch (_: Exception) {
            result = RESULT_STORAGE_ERROR
        } finally {
            privateKeyPassword?.fill(0)
            clearAndDeleteRegularFile(candidate)
        }
        return PublicKeyImportResult(
            code = result,
            stagedInput = stagedInput,
            normalizedCandidate = normalizedCandidate,
            coreParseResult = coreParseResult,
            coreNormalizeResult = coreNormalizeResult,
            permissionResult = permissionResult,
            commitResult = commitResult,
            commitErrno = commitErrno,
        )
    }

    /** Does not clear [password]; the caller owns it. */
    private fun checkPublicKeyPairing(fingerprint: String, password: ByteArray?): Int {
        if (!privateKey.exists()) {
            return NativeBridge.RESULT_SUCCESS
        }
        if (password == null || password.isEmpty()) {
            return NativeBridge.RESULT_INVALID_ARGUMENT
        }
        val pair = NativeBridge.nativePrivateKeyFingerprint(privateKey.absolutePath, password, true)
        return when (pair) {
            null -> RESULT_KEY_PAIR_PASSWORD_FAILED
            fingerprint -> NativeBridge.RESULT_SUCCESS
            else -> RESULT_KEY_PAIR_MISMATCH
        }
    }

    internal fun defaultPublicKeyRecord(): PublicKeyFileRecord? =
        publicKeyFileRecord(publicKey)

    internal fun deleteDefaultPublicKeyForTest(): Boolean = keyMutationLock.withLock {
        withPairDirectoryLock { if (!publicKey.exists()) true else publicKey.delete() }
    }

    internal fun publicKeyFileRecord(file: File): PublicKeyFileRecord? {
        val digest = MessageDigest.getInstance(SHA256_ALGORITHM)
        val buffer = ByteArray(KEY_COPY_BUFFER_SIZE)
        var length = 0L

        return try {
            val status = Os.lstat(file.absolutePath)
            if (!OsConstants.S_ISREG(status.st_mode) ||
                status.st_uid != Os.getuid() ||
                status.st_nlink != 1L ||
                status.st_size < 0L ||
                status.st_size > MAX_KEY_FILE_BYTES
            ) {
                null
            } else {
                FileInputStream(file).use { input ->
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) {
                            break
                        }
                        if (count > 0) {
                            length += count.toLong()
                            if (length > MAX_KEY_FILE_BYTES) {
                                return null
                            }
                            digest.update(buffer, 0, count)
                        }
                    }
                }
                if (length != status.st_size) {
                    null
                } else {
                    PublicKeyFileRecord(
                        length = length,
                        sha256 = digest.digest().joinToString("") { byte ->
                            "%02x".format(byte.toInt() and 0xFF)
                        },
                    )
                }
            }
        } catch (_: Exception) {
            null
        } finally {
            buffer.fill(0)
        }
    }

    private data class PublicKeyCommitResult(
        val code: Int,
        val errno: Int?,
    )

    private fun commitPublicKeyCandidate(
        candidate: File,
    ): PublicKeyCommitResult {
        var backup: File? = null
        var published = false
        var preserveBackup = false
        var failureErrno: Int? = null
        var success = false

        try {
            if (publicKey.exists()) {
                if (!regularFileHasMode(publicKey, PRIVATE_FILE_MODE)) {
                    return PublicKeyCommitResult(
                        RESULT_PUBLIC_KEY_PERMISSION_FAILED,
                        null,
                    )
                }
                backup = createPrivateCandidate(PUBLIC_BACKUP_PREFIX)
                if (!copySensitiveRegularFile(publicKey, backup)) {
                    return PublicKeyCommitResult(
                        RESULT_PUBLIC_KEY_COMMIT_FAILED,
                        null,
                    )
                }
            }
            Os.rename(candidate.absolutePath, publicKey.absolutePath)
            published = true
            if (!fsyncDirectory(keysDirectory)) {
                throw IllegalStateException()
            }
            success = true
            clearAndDeleteRegularFile(backup)
            backup = null
            fsyncDirectory(keysDirectory)
            return PublicKeyCommitResult(
                NativeBridge.RESULT_SUCCESS,
                null,
            )
        } catch (error: android.system.ErrnoException) {
            failureErrno = error.errno
        } catch (_: Exception) {
            failureErrno = android.system.OsConstants.EIO
        } finally {
            if (!success && published) {
                if (backup != null && backup.exists()) {
                    try {
                        Os.rename(backup.absolutePath, publicKey.absolutePath)
                        backup = null
                    } catch (_: Exception) {
                        preserveBackup = true
                        // Preserve the old public key for manual recovery.
                    }
                } else {
                    clearAndDeleteRegularFile(publicKey)
                }
                fsyncDirectory(keysDirectory)
            }
            clearAndDeleteRegularFile(candidate)
            if (!preserveBackup) {
                clearAndDeleteRegularFile(backup)
            }
        }
        return PublicKeyCommitResult(
            RESULT_PUBLIC_KEY_COMMIT_FAILED,
            failureErrno,
        )
    }

    @SuppressLint("NewApi")
    private fun fsyncDirectory(directory: File): Boolean {
        var descriptor: java.io.FileDescriptor? = null
        return try {
            descriptor = Os.open(
                directory.absolutePath,
                OsConstants.O_RDONLY or OsConstants.O_CLOEXEC,
                0,
            )
            Os.fsync(descriptor)
            true
        } catch (_: Exception) {
            false
        } finally {
            descriptor?.let { value ->
                try {
                    Os.close(value)
                } catch (_: Exception) {
                    // The primary result is retained.
                }
            }
        }
    }

    private fun regularFileHasMode(file: File, mode: Int): Boolean = try {
        val status = Os.lstat(file.absolutePath)
        OsConstants.S_ISREG(status.st_mode) &&
            status.st_uid == Os.getuid() &&
            status.st_nlink == 1L &&
            (status.st_mode and PERMISSION_MASK) == mode
    } catch (_: Exception) {
        false
    }

    /**
     * Takes ownership of [password]. The Core validates both the NKPR format
     * and password against a private candidate before the atomic replacement,
     * and a private key that does not belong to the current public key is
     * refused, so the two key files always form one pair.
     */
    fun importEncryptedPrivateKey(
        input: File,
        password: ByteArray,
        legacy: LegacyImport = LegacyImport.NONE,
    ): Int =
        keyMutationLock.withLock {
            try {
                // The rewrite and the upgrade take Core's pair lock themselves,
                // so they run after the import has released it.
                val rewrite = password.copyOf()
                try {
                    var result = withPairDirectoryLock {
                        importEncryptedPrivateKeyLocked(input, password, legacy)
                    }
                    if (result == NativeBridge.RESULT_SUCCESS) {
                        if (legacy == LegacyImport.UPGRADE) {
                            // The import itself stands; only the upgrade is reported.
                            if (upgradeToIdentityKeys(rewrite.copyOf()) != NativeBridge.RESULT_SUCCESS) {
                                result = RESULT_IMPORTED_NOT_UPGRADED
                            }
                        } else {
                            updateOwnKeyFormat(rewrite)
                        }
                    }
                    result
                } finally {
                    rewrite.fill(0)
                }
            } catch (_: Exception) {
                password.fill(0)
                RESULT_STORAGE_ERROR
            }
        }

    private fun importEncryptedPrivateKeyLocked(
        input: File,
        password: ByteArray,
        legacy: LegacyImport,
    ): Int {
        var candidate: File? = null

        return try {
            if (password.isEmpty()) {
                NativeBridge.RESULT_INVALID_ARGUMENT
            } else if (!preparePrivateDirectory(keysDirectory)) {
                RESULT_STORAGE_ERROR
            } else {
                candidate = createPrivateCandidate(PRIVATE_IMPORT_PREFIX)
                if (!copySensitiveRegularFile(input, candidate)) {
                    RESULT_STORAGE_ERROR
                } else if (legacy == LegacyImport.NONE && privateKeyIsLegacy(candidate)) {
                    // The private copy is what Core opens, so this is decided
                    // on those bytes: a file that turned into an older format
                    // after the user was asked is not opened with the password.
                    RESULT_LEGACY_IMPORT_UNCONFIRMED
                } else {
                    // Importing is the explicit action for the user's own key:
                    // NKPR v1 and v2 open only after the user confirmed it.
                    val pair = NativeBridge.nativePrivateKeyFingerprint(
                        candidate.absolutePath,
                        password,
                        legacy != LegacyImport.NONE,
                    )
                    if (pair == null) {
                        // Invalid data and wrong passwords share the authentication failure.
                        NativeBridge.nativeCheckPassword(candidate.absolutePath, password)
                            .takeIf { it != NativeBridge.RESULT_SUCCESS }
                            ?: NativeBridge.RESULT_CORE_ERROR
                    } else if (publicKey.exists() && publicKeyFingerprint(publicKey) != pair) {
                        RESULT_KEY_PAIR_MISMATCH
                    } else if (commitPrivateKeyCandidate(candidate)) {
                        NativeBridge.RESULT_SUCCESS
                    } else {
                        RESULT_STORAGE_ERROR
                    }
                }
            }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        } finally {
            password.fill(0)
            clearAndDeleteRegularFile(candidate)
        }
    }

    /**
     * Replaces the private key with a validated candidate and reports success
     * only after the key directory is synced, so a crash or power loss after
     * the success message cannot bring back the old key or lose the new one.
     * A synced copy of the old key is kept until then; if the sync fails the
     * old key is put back, and if that also fails the copy stays in the key
     * directory for recovery.
     */
    private fun commitPrivateKeyCandidate(candidate: File): Boolean {
        var backup: File? = null
        var published = false
        var success = false
        var preserveBackup = false

        try {
            if (privateKey.exists()) {
                backup = createPrivateCandidate(PRIVATE_BACKUP_PREFIX)
                if (!copySensitiveRegularFile(privateKey, backup) ||
                    !fsyncDirectory(keysDirectory)
                ) {
                    return false
                }
            }
            Os.rename(candidate.absolutePath, privateKey.absolutePath)
            published = true
            success = fsyncDirectory(keysDirectory)
            return success
        } catch (_: Exception) {
            return false
        } finally {
            if (!success && published) {
                if (backup != null) {
                    try {
                        Os.rename(backup.absolutePath, privateKey.absolutePath)
                        backup = null
                    } catch (_: Exception) {
                        // Keep the old key's copy for manual recovery.
                        preserveBackup = true
                    }
                } else {
                    clearAndDeleteRegularFile(privateKey)
                }
                if (!fsyncDirectory(keysDirectory)) {
                    preserveBackup = backup != null
                }
            }
            if (!preserveBackup) {
                clearAndDeleteRegularFile(backup)
                if (success && backup != null) fsyncDirectory(keysDirectory)
            }
        }
    }

    // Staged operation files belong to their own operations and pages, which
    // remove them; deleting the key must not clean files another page uses.
    fun deletePrivateKey(): Int = keyMutationLock.withLock {
        try {
            withPairDirectoryLock {
                val copiesDeleted = deletePrivateKeyCopiesLocked()
                deletionResult(
                    NativeBridge.nativeDeletePrivateKeyUnderPairLock(privateKey.absolutePath),
                    copiesDeleted,
                )
            }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        }
    }

    /**
     * A private key Core deleted beside a residue it kept, such as the fresh
     * stage of an interrupted replacement, is reported as a partial deletion,
     * never as complete; a copy the App could not remove is a failure.
     */
    private fun deletionResult(nativeResult: Int, copiesDeleted: Boolean): Int = when {
        nativeResult != NativeBridge.RESULT_SUCCESS && nativeResult != NativeBridge.RESULT_RESIDUE_RETAINED ->
            nativeResult
        !copiesDeleted -> RESULT_STORAGE_ERROR
        nativeResult == NativeBridge.RESULT_RESIDUE_RETAINED -> RESULT_DELETED_RESIDUE_RETAINED
        else -> NativeBridge.RESULT_SUCCESS
    }

    /**
     * Import candidates and backups are only written while the mutation lock
     * is held, so any found here were left by an interrupted import. They are
     * full copies of a private key, so an explicit deletion removes them too;
     * a copy that cannot be removed safely is reported as a failed deletion.
     */
    private fun deletePrivateKeyCopiesLocked(): Boolean {
        val files = keysDirectory.listFiles() ?: return !keysDirectory.exists()
        var deleted = true
        files.forEach { file ->
            // The backup prefix extends the import prefix.
            if (file.name.startsWith(PRIVATE_IMPORT_PREFIX) && file.name.endsWith(TEMPORARY_SUFFIX) &&
                !deleteOwnedRegularFile(file)
            ) {
                deleted = false
            }
        }
        return deleted
    }

    fun deletePublicKey(): Int = keyMutationLock.withLock {
        try {
            withPairDirectoryLock { deletePublicKeyLocked() }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        }
    }

    private fun deletePublicKeyLocked(): Int =
        if (deleteOwnedRegularFile(publicKey)) NativeBridge.RESULT_SUCCESS else RESULT_STORAGE_ERROR

    fun deleteKeypair(): Int = keyMutationLock.withLock {
        try {
            withPairDirectoryLock {
                val copiesDeleted = deletePrivateKeyCopiesLocked()
                val privateResult = NativeBridge.nativeDeletePrivateKeyUnderPairLock(privateKey.absolutePath)
                // The private key itself is gone even when a residue was kept,
                // so the public key is deleted too and the residue still reported.
                if (privateResult != NativeBridge.RESULT_SUCCESS &&
                    privateResult != NativeBridge.RESULT_RESIDUE_RETAINED
                ) {
                    return@withPairDirectoryLock privateResult
                }
                val publicResult = deletePublicKeyLocked()
                if (publicResult != NativeBridge.RESULT_SUCCESS) publicResult
                else deletionResult(privateResult, copiesDeleted)
            }
        } catch (_: Exception) {
            RESULT_STORAGE_ERROR
        }
    }

    private fun <T> withPairDirectoryLock(block: () -> T): T {
        check(preparePrivateDirectory(keysDirectory))
        val descriptor = NativeBridge.nativeAcquirePairLock(privateKey.absolutePath)
        check(descriptor >= 0)
        try {
            return block()
        } finally {
            NativeBridge.nativeReleasePairLock(descriptor)
        }
    }

    /** Deletes only old import candidates; recovery backups remain available. */
    fun cleanupExpiredCandidates(now: Long = System.currentTimeMillis()): Int =
        keyMutationLock.withLock {
            try {
                if (!keysDirectory.exists()) return@withLock 0
                withPairDirectoryLock {
                    keysDirectory.listFiles().orEmpty().forEach { file ->
                        if (isExpiredImportCandidate(file.name, file.lastModified(), now)) {
                            val status = Os.lstat(file.absolutePath)
                            if (OsConstants.S_ISREG(status.st_mode) && status.st_uid == Os.getuid() &&
                                status.st_nlink == 1L
                            ) clearAndDeleteRegularFile(file)
                        }
                    }
                    recoveryBackupCount()
                }
            } catch (_: Exception) {
                recoveryBackupCount()
            }
        }

    /**
     * Counted under the mutation lock, so an import's short-lived backup is never
     * reported. Core keeps a previous key as `<key>.bak.*` when a replacement
     * cannot roll back, and deleting that key later removes such a copy, so it
     * is reported too. Core stages a new private key as `<key>.tmp.*`; every
     * key operation of the App holds the mutation lock, so one found here was
     * left by an interrupted generation or replacement and may hold a usable
     * key. It is never removed automatically. An empty file holds nothing.
     */
    fun recoveryBackupCount(): Int = keyMutationLock.withLock {
        keysDirectory.listFiles().orEmpty().count { file ->
            isRecoveryResidueName(file.name) && ownedRegularFile(file) && file.length() > 0L
        }
    }

    internal fun isRecoveryResidueName(name: String): Boolean =
        name.startsWith(PUBLIC_BACKUP_PREFIX) || name.startsWith(PRIVATE_BACKUP_PREFIX) ||
            name.startsWith("$PUBLIC_KEY_NAME.bak.") || name.startsWith("$PRIVATE_KEY_NAME.bak.") ||
            name.startsWith("$PRIVATE_KEY_NAME.tmp.")

    private fun ownedRegularFile(file: File): Boolean = try {
        val status = Os.lstat(file.absolutePath)
        OsConstants.S_ISREG(status.st_mode) && status.st_uid == Os.getuid() && status.st_nlink == 1L
    } catch (_: Exception) { false }

    internal fun isExpiredImportCandidate(name: String, modified: Long, now: Long): Boolean =
        name.endsWith(TEMPORARY_SUFFIX) &&
            (name.startsWith(PUBLIC_IMPORT_PREFIX) || name.startsWith(PRIVATE_IMPORT_PREFIX)) &&
            !name.startsWith(PUBLIC_BACKUP_PREFIX) && !name.startsWith(PRIVATE_BACKUP_PREFIX) &&
            modified > 0L && now >= modified && now - modified >= TEMPORARY_MAX_AGE_MILLIS

    private fun deleteOwnedRegularFile(file: File): Boolean {
        val status = try {
            Os.lstat(file.absolutePath)
        } catch (error: android.system.ErrnoException) {
            return error.errno == OsConstants.ENOENT
        }
        if (!OsConstants.S_ISREG(status.st_mode) ||
            status.st_uid != Os.getuid() ||
            status.st_nlink != 1L
        ) {
            return false
        }
        if (!overwriteRegularFile(file) || !file.delete()) {
            return false
        }
        return fsyncDirectory(keysDirectory)
    }

    private fun createPrivateCandidate(prefix: String): File {
        val candidate = File.createTempFile(prefix, TEMPORARY_SUFFIX, keysDirectory)
        Os.chmod(candidate.absolutePath, PRIVATE_FILE_MODE)
        if (!setAndVerifyRegularFileMode(candidate, PRIVATE_FILE_MODE)) {
            clearAndDeleteRegularFile(candidate)
            throw IllegalStateException()
        }
        return candidate
    }

    private fun createPrivateCandidatePath(prefix: String): File {
        val candidate = createPrivateCandidate(prefix)
        if (!candidate.delete()) {
            clearAndDeleteRegularFile(candidate)
            throw IllegalStateException()
        }
        return candidate
    }

    private fun copySensitiveRegularFile(source: File, destination: File): Boolean {
        val buffer = ByteArray(KEY_COPY_BUFFER_SIZE)
        var total = 0L

        return try {
            val sourceStatus = Os.lstat(source.absolutePath)
            if (!OsConstants.S_ISREG(sourceStatus.st_mode)) {
                return false
            }
            FileInputStream(source).use { input ->
                FileOutputStream(destination, false).use { output ->
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) {
                            break
                        }
                        if (count == 0) {
                            continue
                        }
                        total += count.toLong()
                        if (total > MAX_KEY_FILE_BYTES) {
                            return false
                        }
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
            }
            total > 0L && setAndVerifyRegularFileMode(
                destination,
                PRIVATE_FILE_MODE,
            )
        } catch (_: Exception) {
            false
        } finally {
            buffer.fill(0)
            if (total == 0L || total > MAX_KEY_FILE_BYTES) {
                clearAndDeleteRegularFile(destination)
            }
        }
    }

    private fun clearAndDeleteRegularFile(file: File?) {
        if (file == null || !file.exists()) {
            return
        }
        try {
            val status = Os.lstat(file.absolutePath)
            if (OsConstants.S_ISREG(status.st_mode)) {
                overwriteRegularFile(file)
            }
        } catch (_: Exception) {
            // Deletion is still attempted; no key path or contents are logged.
        } finally {
            file.delete()
        }
    }

    private fun overwriteRegularFile(file: File): Boolean = try {
        RandomAccessFile(file, READ_WRITE_MODE).use { stream ->
            val zeros = ByteArray(CACHE_CLEAR_BUFFER_SIZE)
            try {
                var remaining = stream.length()
                stream.seek(0L)
                while (remaining > 0L) {
                    val count = minOf(
                        remaining,
                        zeros.size.toLong(),
                    ).toInt()
                    stream.write(zeros, 0, count)
                    remaining -= count.toLong()
                }
                stream.fd.sync()
            } finally {
                zeros.fill(0)
            }
        }
        true
    } catch (_: Exception) {
        false
    }

    private fun preparePrivateDirectory(directory: File): Boolean {
        if (!directory.exists() && !directory.mkdir()) {
            return false
        }
        val initialStatus = Os.lstat(directory.absolutePath)
        if (!OsConstants.S_ISDIR(initialStatus.st_mode) || initialStatus.st_uid != Os.getuid()) {
            return false
        }
        Os.chmod(directory.absolutePath, PRIVATE_DIRECTORY_MODE)
        val status = Os.lstat(directory.absolutePath)
        return OsConstants.S_ISDIR(status.st_mode) && status.st_uid == Os.getuid() &&
            (status.st_mode and PERMISSION_MASK) == PRIVATE_DIRECTORY_MODE
    }

    private fun setAndVerifyRegularFileMode(file: File, mode: Int): Boolean {
        val initialStatus = Os.lstat(file.absolutePath)
        if (!OsConstants.S_ISREG(initialStatus.st_mode) ||
            initialStatus.st_uid != Os.getuid() ||
            initialStatus.st_nlink != 1L
        ) {
            return false
        }
        Os.chmod(file.absolutePath, mode)
        val status = Os.lstat(file.absolutePath)
        return OsConstants.S_ISREG(status.st_mode) &&
            status.st_uid == Os.getuid() &&
            status.st_nlink == 1L &&
            (status.st_mode and PERMISSION_MASK) == mode
    }

    companion object {
        private val keyMutationLock = ReentrantLock()
        private const val TEMPORARY_MAX_AGE_MILLIS = 24L * 60L * 60L * 1000L
        const val RESULT_STORAGE_ERROR = -4
        const val RESULT_FINGERPRINT_MISMATCH = -6
        const val RESULT_PUBLIC_KEY_COPY_FAILED = -10
        const val RESULT_PUBLIC_KEY_PARSE_FAILED = -11
        const val RESULT_PUBLIC_KEY_NORMALIZE_FAILED = -12
        const val RESULT_PUBLIC_KEY_PERMISSION_FAILED = -13
        const val RESULT_PUBLIC_KEY_COMMIT_FAILED = -14
        const val RESULT_PUBLIC_KEY_INTEGRITY_FAILED = -15
        const val RESULT_KEY_PAIR_MISMATCH = -16
        const val RESULT_KEY_PAIR_PASSWORD_FAILED = -17

        /** The key is deleted, but a residue that may hold a private key remains. */
        const val RESULT_DELETED_RESIDUE_RETAINED = -18
        /** Signing needs an identity key; this device still has a 4.x key. */
        const val RESULT_SIGNING_KEY_LEGACY = -19
        const val RESULT_ALREADY_IDENTITY = -20
        /** Core's signature failures, moved clear of the codes above. */
        const val RESULT_SIGNATURE_INVALID = -30
        const val RESULT_SIGNATURE_REQUIRED = -31
        const val RESULT_SIGNER_NOT_TRUSTED = -32
        /**
         * A private key in the NKPR v1 or v2 format (NekoKEM 5.2 and earlier)
         * was offered as a temporary key. Such a file can be built to open
         * under several passwords, so it is used only as this device's own
         * key, through the private-key import; see docs/key-commitment.md.
         */
        const val RESULT_LEGACY_PRIVATE_KEY = -33

        /**
         * An imported file was in the NKPR v1 or v2 format although the user
         * was not asked about it: it changed after it was checked. Nothing
         * was opened or imported.
         */
        const val RESULT_LEGACY_IMPORT_UNCONFIRMED = -34

        /** A 4.x private key was imported, but upgrading it to an identity key failed. */
        const val RESULT_IMPORTED_NOT_UPGRADED = -35

        fun signatureCode(code: Int): Int = when (code) {
            NativeBridge.RESULT_SIGNATURE_INVALID -> RESULT_SIGNATURE_INVALID
            NativeBridge.RESULT_SIGNATURE_REQUIRED -> RESULT_SIGNATURE_REQUIRED
            NativeBridge.RESULT_SIGNER_NOT_TRUSTED -> RESULT_SIGNER_NOT_TRUSTED
            NativeBridge.RESULT_LEGACY_PRIVATE_KEY -> RESULT_LEGACY_PRIVATE_KEY
            else -> code
        }
        private const val CACHE_CLEAR_BUFFER_SIZE = 64 * 1024
        private const val KEY_COPY_BUFFER_SIZE = 64 * 1024
        private const val MAX_KEY_FILE_BYTES = 16L * 1024L * 1024L

        private const val KEYS_DIRECTORY_NAME = "keys"
        private const val PUBLIC_KEY_NAME = "public.key"
        private const val PRIVATE_KEY_NAME = "private.nkpr.enc"
        private const val PUBLIC_IMPORT_PREFIX = "nkem-pub-"
        private const val PUBLIC_BACKUP_PREFIX = "nkem-pub-backup-"
        private const val PRIVATE_IMPORT_PREFIX = "nkem-prv-"
        private const val PRIVATE_BACKUP_PREFIX = "nkem-prv-backup-"
        private const val TEMPORARY_SUFFIX = ".tmp"
        private const val READ_WRITE_MODE = "rw"
        private const val PERMISSION_MASK = 0x1FF
        private const val PRIVATE_DIRECTORY_MODE = 0x1C0
        private const val PRIVATE_FILE_MODE = 0x180
        private const val SHA256_ALGORITHM = "SHA-256"
    }
}
