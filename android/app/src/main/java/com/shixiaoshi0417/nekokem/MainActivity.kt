package com.shixiaoshi0417.nekokem

import android.content.Context
import com.shixiaoshi0417.nekokem.i18n.AppLanguages
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.annotation.StringRes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.platform.LocalWindowInfo
import kotlinx.coroutines.flow.first
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.shixiaoshi0417.nekokem.files.PageCache
import com.shixiaoshi0417.nekokem.files.PreparedDecryption
import com.shixiaoshi0417.nekokem.files.PreparedEncryption
import com.shixiaoshi0417.nekokem.files.PreparedKeyExport
import com.shixiaoshi0417.nekokem.files.SafFileWorkflow
import com.shixiaoshi0417.nekokem.files.SaveDocumentContract
import com.shixiaoshi0417.nekokem.files.SelectedDocument
import com.shixiaoshi0417.nekokem.files.decryptedDocumentRequest
import com.shixiaoshi0417.nekokem.files.DecryptFolderAccess
import com.shixiaoshi0417.nekokem.files.DecryptFolderStore
import com.shixiaoshi0417.nekokem.files.SaveDocumentRequest
import com.shixiaoshi0417.nekokem.files.encryptedDocumentRequest
import com.shixiaoshi0417.nekokem.files.encryptedPrivateKeyExportRequest
import com.shixiaoshi0417.nekokem.files.reencryptedDocumentRequest
import com.shixiaoshi0417.nekokem.files.publicKeyExportRequest
import com.shixiaoshi0417.nekokem.files.legacyPublicKeyExportRequest
import com.shixiaoshi0417.nekokem.files.legacyPrivateKeyExportRequest
import com.shixiaoshi0417.nekokem.keys.SignatureReport
import com.shixiaoshi0417.nekokem.ui.SignatureSettings
import com.shixiaoshi0417.nekokem.ui.ScreenSecurityStore
import com.shixiaoshi0417.nekokem.ui.SignatureSettingsStore
import com.shixiaoshi0417.nekokem.ui.UnsignedEncryptionWarningDialog
import com.shixiaoshi0417.nekokem.ui.UpdateAvailableDialog
import com.shixiaoshi0417.nekokem.keys.LegacyImport
import com.shixiaoshi0417.nekokem.keys.LocalKeyManager
import com.shixiaoshi0417.nekokem.keys.LocalKeyState
import com.shixiaoshi0417.nekokem.keys.PasswordManagerCredentials
import com.shixiaoshi0417.nekokem.keys.PublicKeyContact
import com.shixiaoshi0417.nekokem.keys.PublicKeyContacts
import com.shixiaoshi0417.nekokem.keys.PublicKeyContactsState
import com.shixiaoshi0417.nekokem.keys.PendingTemporaryPrivateKey
import com.shixiaoshi0417.nekokem.keys.TemporaryPrivateKey
import com.shixiaoshi0417.nekokem.keys.TemporaryPublicKey
import com.shixiaoshi0417.nekokem.nativecore.NativeBridge
import com.shixiaoshi0417.nekokem.progress.OperationProgressSnapshot
import com.shixiaoshi0417.nekokem.progress.OperationProgressTracker
import com.shixiaoshi0417.nekokem.ui.AppAlertDialog
import com.shixiaoshi0417.nekokem.ui.DialogButton
import com.shixiaoshi0417.nekokem.ui.ChangePasswordDialog
import com.shixiaoshi0417.nekokem.ui.GeneratePasswordDialog
import com.shixiaoshi0417.nekokem.ui.PasswordManagerOptions
import com.shixiaoshi0417.nekokem.ui.findActivity
import com.shixiaoshi0417.nekokem.ui.FileInputState
import com.shixiaoshi0417.nekokem.ui.InputSelectionEvent
import com.shixiaoshi0417.nekokem.ui.NekoKEMActions
import com.shixiaoshi0417.nekokem.ui.NekoKEMAppShell
import com.shixiaoshi0417.nekokem.ui.UiStyle
import com.shixiaoshi0417.nekokem.ui.UiStyles
import com.shixiaoshi0417.nekokem.ui.theme.ThemeColorSettings
import com.shixiaoshi0417.nekokem.ui.theme.ThemeColors
import com.shixiaoshi0417.nekokem.ui.NekoKEMUiState
import com.shixiaoshi0417.nekokem.ui.OperationCompletedDialog
import com.shixiaoshi0417.nekokem.ui.OperationErrorDialog
import com.shixiaoshi0417.nekokem.ui.OperationProgressDialog
import com.shixiaoshi0417.nekokem.ui.OperationResultDetail
import com.shixiaoshi0417.nekokem.ui.SinglePasswordDialog
import com.shixiaoshi0417.nekokem.ui.PublicKeyContactPicker
import com.shixiaoshi0417.nekokem.ui.RecipientPickerDialog
import com.shixiaoshi0417.nekokem.ui.UnverifiedContactDialog
import com.shixiaoshi0417.nekokem.ui.PublicKeyContactNoteDialog
import com.shixiaoshi0417.nekokem.ui.DeletePublicKeyContactDialog
import com.shixiaoshi0417.nekokem.ui.FingerprintQrDialog
import com.shixiaoshi0417.nekokem.ui.FingerprintScanOutcome
import com.shixiaoshi0417.nekokem.ui.FingerprintScanResultDialog
import com.shixiaoshi0417.nekokem.ui.FingerprintScanner
import com.shixiaoshi0417.nekokem.ui.fingerprintScanOutcome
import com.shixiaoshi0417.nekokem.ui.runWithUiBusyReset
import com.shixiaoshi0417.nekokem.ui.theme.NekoKEMTheme
import com.shixiaoshi0417.nekokem.update.ReleaseInfo
import com.shixiaoshi0417.nekokem.update.Releases
import com.shixiaoshi0417.nekokem.update.UpdateResult
import com.shixiaoshi0417.nekokem.update.UpdateSettings
import com.shixiaoshi0417.nekokem.update.UpdateSettingsStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private var pageCache: PageCache? = null

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguages.localizedContext(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Before anything is drawn, so no unprotected frame reaches the recent-apps preview.
        ScreenSecurityStore.apply(window, ScreenSecurityStore.read(this))
        // A recreated page may start while the old page's Core call still runs;
        // each page stages files only in its own cache directory.
        val page = PageCache.open(cacheDir)
        pageCache = page
        val keyManager = LocalKeyManager(applicationContext)
        val fileWorkflow = SafFileWorkflow(this, keyManager, page.directory)
        val publicKeyContacts = PublicKeyContacts(applicationContext, keyManager, page.directory)

        setContent {
            var uiStyle by remember { mutableStateOf(UiStyles.selection(this)) }
            var themeColors by remember { mutableStateOf(ThemeColors.selection(this)) }
            NekoKEMTheme(
                uiStyle = uiStyle,
                dynamicColor = themeColors.dynamic,
                themeColor = themeColors.color,
            ) {
                val nativeStatus = remember { readNativeStatus() }
                NekoKEMRoute(
                    uiStyle = uiStyle,
                    onUiStyleChange = { style ->
                        if (UiStyles.setSelection(this, style)) uiStyle = style
                    },
                    themeColors = themeColors,
                    onThemeColorsChange = { settings ->
                        if (ThemeColors.setSelection(this, settings)) themeColors = settings
                    },
                    nativeConnected = nativeStatus.connected,
                    nativeVersion = nativeStatus.version,
                    page = page,
                    keyManager = keyManager,
                    fileWorkflow = fileWorkflow,
                    publicKeyContacts = publicKeyContacts,
                )
            }
        }
    }

    override fun onDestroy() {
        // Cancels this page's operations; its files go once they have returned.
        pageCache?.close()
        pageCache = null
        super.onDestroy()
    }
}

private data class NativeStatus(
    val connected: Boolean,
    val version: String?,
)

private data class CompletedOperation(
    @StringRes val operationResource: Int,
    val details: List<OperationResultDetail>,
    val progress: OperationProgressSnapshot? = null,
)

private data class FailedOperation(
    @StringRes val operationResource: Int,
    val reason: String,
)

private enum class PendingOutputAction {
    ENCRYPT_FILE,
    SAVE_DECRYPTED_FILE,
    EXPORT_PUBLIC_KEY,
    EXPORT_PRIVATE_KEY,
    EXPORT_LEGACY_PUBLIC_KEY,
    EXPORT_LEGACY_PRIVATE_KEY,
}

private enum class PendingKeyImport {
    PUBLIC_KEY,
    PRIVATE_KEY,
}

/** The recipients ticked in Encrypt's dialog; [open] while it is shown. */
private data class RecipientPick(
    val own: Boolean = false,
    val contactIds: List<String> = emptyList(),
    val extras: List<TemporaryPublicKey> = emptyList(),
    val open: Boolean = true,
    /** Picked for re-encrypting an encrypted file instead of encrypting. */
    val reencrypt: Boolean = false,
)

private enum class PasswordPrompt {
    CHECK_PRIVATE_KEY,
    IMPORT_PRIVATE_KEY,
    IMPORT_PUBLIC_KEY,
    SELECT_TEMPORARY_PRIVATE_KEY,
    DECRYPT_FILE,
    SIGN_ENCRYPTION,
    REENCRYPT_FILE,
    UPGRADE_KEY,
    EXPORT_LEGACY_PRIVATE_KEY,
}

private enum class DeleteTarget(
    @StringRes val titleResource: Int,
    @StringRes val messageResource: Int,
    @StringRes val operationResource: Int,
) {
    PUBLIC_KEY(
        R.string.delete_public_key_title,
        R.string.delete_public_key_message,
        R.string.operation_delete_public_key,
    ),
    PRIVATE_KEY(
        R.string.delete_private_key_title,
        R.string.delete_private_key_message,
        R.string.operation_delete_private_key,
    ),
    KEYPAIR(
        R.string.delete_keypair_title,
        R.string.delete_keypair_message,
        R.string.operation_delete_keypair,
    ),
}

private fun readNativeStatus(): NativeStatus = try {
    NativeBridge.nativeCoreTest()
    NativeStatus(true, NativeBridge.nativeVersion())
} catch (_: LinkageError) {
    NativeStatus(false, null)
}

@Composable
private fun NekoKEMRoute(
    uiStyle: UiStyle,
    onUiStyleChange: (UiStyle) -> Unit,
    themeColors: ThemeColorSettings,
    onThemeColorsChange: (ThemeColorSettings) -> Unit,
    nativeConnected: Boolean,
    nativeVersion: String?,
    page: PageCache,
    keyManager: LocalKeyManager,
    fileWorkflow: SafFileWorkflow,
    publicKeyContacts: PublicKeyContacts,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    // Blocking key and file work of this page; the page cache outlives it.
    suspend fun <T> pageWork(block: () -> T): T =
        withContext(Dispatchers.IO) { page.run(block) }

    val snackbarHostState = remember { SnackbarHostState() }
    var keyState by remember { mutableStateOf(LocalKeyState(false, null)) }
    var contactsState by remember { mutableStateOf(PublicKeyContactsState()) }
    // Saved-contact recipients, in order: one keeps NKEM v3, several share NKEM v4.
    var selectedContactIds by rememberSaveable { mutableStateOf<List<String>>(emptyList()) }
    // Checkboxes on the contacts page; applied only by an explicit action.
    var contactSelection by rememberSaveable { mutableStateOf<List<String>>(emptyList()) }
    var contactAwaitingSave by remember { mutableStateOf<TemporaryPublicKey?>(null) }
    var contactUpgrades by remember { mutableStateOf<PublicKeyContact?>(null) }
    var contactToEdit by remember { mutableStateOf<PublicKeyContact?>(null) }
    var contactToDelete by remember { mutableStateOf<PublicKeyContact?>(null) }
    var showFingerprintQr by remember { mutableStateOf(false) }
    var contactToScan by remember { mutableStateOf<PublicKeyContact?>(null) }
    var scanResult by remember { mutableStateOf<Pair<PublicKeyContact, FingerprintScanOutcome>?>(null) }
    var showContactPicker by remember { mutableStateOf(false) }
    // What Encrypt's dialog has ticked; nothing is ticked for the user.
    var recipientPick by remember { mutableStateOf<RecipientPick?>(null) }
    // Using a contact whose fingerprint was never verified asks first.
    var unverifiedUse by remember { mutableStateOf<Pair<List<PublicKeyContact>, () -> Unit>?>(null) }
    val selectedContacts = selectedContactIds.mapNotNull { id -> contactsState.contacts.firstOrNull { it.id == id } }
    val selectedContactId = selectedContactIds.singleOrNull()
    val selectedContact = if (selectedContactId != null) selectedContacts.firstOrNull() else null
    var selectedInputState by rememberSaveable(
        stateSaver = FileInputState.Saver,
    ) {
        mutableStateOf(FileInputState())
    }
    var pendingOutputAction by remember { mutableStateOf<PendingOutputAction?>(null) }
    var pendingKeyImport by remember { mutableStateOf<PendingKeyImport?>(null) }
    var pendingPrivateImportUri by remember { mutableStateOf<Uri?>(null) }
    // A private key to import in the format of NekoKEM 5.2 and earlier is
    // asked about before the password: the NKPR version shown (1 or 2), the
    // warning before keeping a 4.x key as it is, and the user's answer.
    var legacyImportVersion by remember { mutableIntStateOf(0) }
    var confirmLegacyKeep by remember { mutableStateOf(false) }
    var privateImportChoice by remember { mutableStateOf(LegacyImport.NONE) }
    var pendingPublicImportUri by remember { mutableStateOf<Uri?>(null) }
    var pendingTemporaryPrivateKey by remember {
        mutableStateOf<PendingTemporaryPrivateKey?>(null)
    }
    var temporaryPublicKey by remember {
        mutableStateOf<TemporaryPublicKey?>(null)
    }
    var temporaryPrivateKey by remember {
        mutableStateOf<TemporaryPrivateKey?>(null)
    }
    var publicKeyAwaitingConfirmation by remember {
        mutableStateOf<TemporaryPublicKey?>(null)
    }
    var preparedEncryption by remember { mutableStateOf<PreparedEncryption?>(null) }
    // Encrypt and Re-encrypt save their prepared file the same way.
    var preparedEncryptionOperation by remember { mutableIntStateOf(R.string.operation_encrypt_file) }
    var preparedKeyExport by remember { mutableStateOf<PreparedKeyExport?>(null) }
    var encryptionPreparationProgress by remember {
        mutableStateOf<OperationProgressSnapshot?>(null)
    }
    var preparedDecryption by remember { mutableStateOf<PreparedDecryption?>(null) }
    var decryptionPreparationProgress by remember {
        mutableStateOf<OperationProgressSnapshot?>(null)
    }
    var running by remember { mutableStateOf(false) }
    var showGeneratePasswordDialog by remember { mutableStateOf(false) }
    var showChangePasswordDialog by remember { mutableStateOf(false) }
    var passwordPrompt by remember { mutableStateOf<PasswordPrompt?>(null) }
    var pendingDelete by remember { mutableStateOf<DeleteTarget?>(null) }
    var confirmPrivateKeyReplacement by remember { mutableStateOf(false) }
    var confirmPublicKeyReplacement by remember { mutableStateOf(false) }
    var confirmKeypairReplacement by remember { mutableStateOf(false) }
    var replaceKeypair by remember { mutableStateOf(false) }
    var activeProgressOperation by remember { mutableStateOf<Int?>(null) }
    var activeProgressTracker by remember {
        mutableStateOf<OperationProgressTracker?>(null)
    }
    var progressSnapshot by remember { mutableStateOf(OperationProgressSnapshot()) }
    var progressCancelRequested by remember { mutableStateOf(false) }
    var completedOperation by remember { mutableStateOf<CompletedOperation?>(null) }
    var failedOperation by remember { mutableStateOf<FailedOperation?>(null) }
    // Saved across recreation, so a dismissed warning returns only for new backups.
    var recoveryBackupCount by rememberSaveable { mutableStateOf(0) }
    var recoveryWarningDismissed by rememberSaveable { mutableStateOf(false) }
    // Signing is on unless the user turned it off behind the red warning.
    var signatureSettings by remember { mutableStateOf(SignatureSettingsStore.read(context)) }
    var secureScreen by remember { mutableStateOf(ScreenSecurityStore.read(context)) }
    var confirmUnsignedEncryption by remember { mutableStateOf(false) }
    // Update checks: automatic once a day unless turned off; the dialog only links to the release page.
    var updateSettings by remember { mutableStateOf(UpdateSettingsStore.read(context)) }
    var updateChecking by remember { mutableStateOf(false) }
    // Decrypted files go straight to this folder when one is set; otherwise the save dialog asks.
    val decryptFolderAccess = remember { DecryptFolderAccess(context) }
    var decryptFolder by remember { mutableStateOf(DecryptFolderStore.read(context)) }
    var decryptFolderName by remember { mutableStateOf<String?>(null) }
    // Bumped on every pick, so a regained grant on the same folder shows its name again.
    var decryptFolderChecks by remember { mutableStateOf(0) }
    var availableRelease by remember { mutableStateOf<ReleaseInfo?>(null) }
    val currentVersion = remember { installedVersion(context) }
    val selectedInputUri = selectedInputState.uriString?.let(Uri::parse)
    val selectedInputName = selectedInputState.displayName
    val selectedDocument = if (
        selectedInputState.isSelected && selectedInputUri != null
    ) {
        SelectedDocument(
            uri = selectedInputUri,
            displayName = checkNotNull(selectedInputName),
        )
    } else {
        null
    }

    fun transitionInputSelection(
        event: InputSelectionEvent,
        uri: Uri? = null,
        displayName: String? = null,
    ) {
        selectedInputState = selectedInputState.transition(
            event = event,
            newUriString = uri?.toString(),
            newDisplayName = displayName,
        )
    }

    fun clearFileSelection(
        event: InputSelectionEvent = InputSelectionEvent.EXPLICIT_CLEAR,
    ) {
        transitionInputSelection(event)
    }

    fun resetOperationState() {
        completedOperation = null
        failedOperation = null
    }

    fun showSnackbar(@StringRes messageResource: Int) {
        val message = context.getString(messageResource)
        scope.launch { snackbarHostState.showSnackbar(message) }
    }

    suspend fun refreshState() {
        keyState = pageWork {
            try {
                keyManager.readState()
            } catch (_: Exception) {
                LocalKeyState(false, null)
            }
        }
        contactsState = pageWork { publicKeyContacts.readState() }
        val backups = pageWork { keyManager.recoveryBackupCount() + fileWorkflow.recoveryBackupCount() }
        if (backups > recoveryBackupCount) recoveryWarningDismissed = false
        recoveryBackupCount = backups
        // Checkbox state only: deleted entries leave the pending selection. Chosen
        // recipients are kept and reported as unavailable, never dropped silently.
        contactSelection = contactSelection.filter { id -> contactsState.contacts.any { it.id == id } }
    }

    fun reportFailure(@StringRes operationResource: Int, code: Int) {
        failedOperation = FailedOperation(
            operationResource,
            resultReason(context, operationResource, code),
        )
    }

    fun reportFailureReason(
        @StringRes operationResource: Int,
        @StringRes reasonResource: Int,
    ) {
        failedOperation = FailedOperation(
            operationResource,
            context.getString(reasonResource),
        )
    }

    // Names the saved contact that stopped an encryption; nothing was encrypted.
    fun reportRecipientFailure(code: Int, failedId: String?) {
        val reason = resultReason(context, R.string.operation_select_contact, code)
        val failed = contactsState.contacts.firstOrNull { it.id == failedId }
        failedOperation = FailedOperation(
            R.string.operation_select_contact,
            if (failed == null) reason
            else reason + "\n" + context.getString(R.string.contact_failed_recipient, failed.label),
        )
    }

    fun selectContact(contact: PublicKeyContact) {
        val previous = temporaryPublicKey
        temporaryPublicKey = null
        selectedContactIds = listOf(contact.id)
        transitionInputSelection(InputSelectionEvent.KEY_SELECTION_CHANGED)
        scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(previous) } }
        showSnackbar(R.string.contact_selected)
    }

    fun cancelRecipientPick() {
        val abandoned = recipientPick?.extras.orEmpty()
        recipientPick = null
        if (abandoned.isNotEmpty()) scope.launch { pageWork { abandoned.forEach { fileWorkflow.discardTemporaryPublicKey(it) } } }
    }

    /** Runs [proceed] now if every contact is verified, otherwise after the warning. */
    fun confirmVerified(contacts: List<PublicKeyContact>, proceed: () -> Unit) {
        val unverified = contacts.filterNot { it.verified }
        if (unverified.isEmpty()) proceed() else unverifiedUse = unverified to proceed
    }

    fun runContactOperation(@StringRes operation: Int, @StringRes success: Int, action: () -> Int) {
        if (running) return
        running = true
        scope.launch {
            try {
                val code = pageWork { action() }
                refreshState()
                if (code == NativeBridge.RESULT_SUCCESS) showSnackbar(success)
                else reportFailure(operation, code)
            } catch (_: Exception) {
                reportFailure(operation, LocalKeyManager.RESULT_STORAGE_ERROR)
            } finally {
                running = false
            }
        }
    }

    fun keyCompletionDetails(
        fileName: String,
        fingerprint: String? = null,
    ): List<OperationResultDetail> = buildList {
        add(OperationResultDetail(R.string.completion_file, fileName))
        fingerprint?.let { value ->
            add(
                OperationResultDetail(
                    R.string.completion_fingerprint,
                    value,
                ),
            )
        }
    }

    /**
     * Hands [password] to the system password manager under the current key's
     * name and reports the outcome. Takes ownership of [password].
     */
    suspend fun saveToPasswordManager(password: ByteArray) {
        try {
            val activity = context.findActivity() ?: return
            val result = PasswordManagerCredentials.save(
                activity,
                PasswordManagerCredentials.credentialId(keyState.fingerprint),
                password,
            )
            when (result) {
                PasswordManagerCredentials.SaveResult.SAVED ->
                    showSnackbar(R.string.snackbar_password_manager_saved)
                PasswordManagerCredentials.SaveResult.CANCELLED -> Unit
                PasswordManagerCredentials.SaveResult.UNAVAILABLE ->
                    showSnackbar(R.string.password_manager_unavailable)
                PasswordManagerCredentials.SaveResult.FAILED ->
                    showSnackbar(R.string.snackbar_password_manager_not_saved)
            }
        } finally {
            password.fill(0)
        }
    }

    /**
     * [passwordToSave] is a copy of the password that the operation accepted;
     * it goes to the password manager after success and is cleared either way.
     */
    fun runKeyOperation(
        @StringRes operationResource: Int,
        sensitiveInput: ByteArray? = null,
        passwordToSave: ByteArray? = null,
        completionDetails: (LocalKeyState) -> List<OperationResultDetail> = {
            emptyList()
        },
        operation: () -> Int,
    ) {
        if (running) {
            sensitiveInput?.fill(0)
            passwordToSave?.fill(0)
            return
        }
        scope.launch {
            val result = try {
                runWithUiBusyReset(
                    setBusy = { running = it },
                    cleanup = { sensitiveInput?.fill(0) },
                ) {
                    pageWork { operation() }
                }
            } catch (_: Exception) {
                LocalKeyManager.RESULT_STORAGE_ERROR
            }
            if (result != NativeBridge.RESULT_SUCCESS) passwordToSave?.fill(0)
            if (result == NativeBridge.RESULT_SUCCESS) {
                completedOperation = CompletedOperation(
                    operationResource = operationResource,
                    details = emptyList(),
                )
            } else {
                reportFailure(operationResource, result)
            }
            refreshState()
            if (result == NativeBridge.RESULT_SUCCESS) {
                completedOperation = CompletedOperation(
                    operationResource = operationResource,
                    details = completionDetails(keyState),
                )
                passwordToSave?.let { saveToPasswordManager(it) }
            }
        }
    }

    /** Takes ownership of [privateKeyPassword]. */
    fun importPublicKeyFrom(uri: Uri, privateKeyPassword: ByteArray?) {
        var displayName = context.getString(R.string.default_public_key_filename)
        runKeyOperation(
            operationResource = R.string.operation_import_public_key,
            sensitiveInput = privateKeyPassword,
            completionDetails = { state ->
                keyCompletionDetails(displayName, state.fingerprint)
            },
        ) {
            displayName = fileWorkflow.describe(uri).displayName
            fileWorkflow.importPublicKey(uri, privateKeyPassword)
        }
    }

    fun beginProgress(@StringRes operationResource: Int): OperationProgressTracker {
        lateinit var tracker: OperationProgressTracker
        tracker = OperationProgressTracker { update ->
            scope.launch {
                if (activeProgressTracker === tracker) {
                    progressSnapshot = update
                }
            }
        }
        page.track(tracker)
        activeProgressTracker = tracker
        activeProgressOperation = operationResource
        progressSnapshot = OperationProgressSnapshot()
        progressCancelRequested = false
        running = true
        return tracker
    }

    fun endProgress(tracker: OperationProgressTracker) {
        page.untrack(tracker)
        if (activeProgressTracker === tracker) {
            activeProgressTracker = null
            activeProgressOperation = null
            progressCancelRequested = false
        }
        running = false
    }

    suspend fun reportFileResult(
        @StringRes operationResource: Int,
        code: Int,
        progress: OperationProgressSnapshot,
        fileName: String,
        extraDetails: List<OperationResultDetail> = emptyList(),
    ) {
        // The selection and the result dialog come first: the page may already
        // be idle, and refreshing can wait on the key lock for a while.
        when (code) {
            NativeBridge.RESULT_SUCCESS -> clearFileSelection(
                if (operationResource == R.string.operation_encrypt_file ||
                    operationResource == R.string.operation_reencrypt_file
                ) {
                    InputSelectionEvent.ENCRYPTION_SUCCEEDED
                } else {
                    InputSelectionEvent.DECRYPTION_SUCCEEDED
                },
            )
            NativeBridge.RESULT_CANCELLED -> transitionInputSelection(
                InputSelectionEvent.OPERATION_CANCELLED,
            )
            else -> transitionInputSelection(
                InputSelectionEvent.OPERATION_FAILED,
            )
        }
        when (code) {
            NativeBridge.RESULT_SUCCESS -> completedOperation = CompletedOperation(
                operationResource = operationResource,
                details = listOf(
                    OperationResultDetail(
                        R.string.completion_file,
                        fileName,
                    ),
                ) + extraDetails,
                progress = progress,
            )

            NativeBridge.RESULT_CANCELLED -> showSnackbar(
                R.string.snackbar_operation_cancelled,
            )

            else -> reportFailure(operationResource, code)
        }
        refreshState()
    }

    val selectFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        // Busy until the name is known: no operation starts on the previous
        // file, and no slower lookup replaces a newer selection.
        if (uri != null && !running) {
            running = true
            scope.launch {
                try {
                    val document = pageWork { fileWorkflow.describe(uri) }
                    transitionInputSelection(
                        InputSelectionEvent.SELECT_NEW,
                        document.uri,
                        document.displayName,
                    )
                } finally {
                    running = false
                }
            }
        }
    }

    fun cancelPrivateImport() {
        legacyImportVersion = 0
        confirmLegacyKeep = false
        privateImportChoice = LegacyImport.NONE
        pendingPrivateImportUri = null
    }

    /** Reads the chosen key's header (no password) and asks about an older format first. */
    fun continuePrivateImport() {
        val uri = pendingPrivateImportUri ?: return
        privateImportChoice = LegacyImport.NONE
        if (running) {
            cancelPrivateImport()
            return
        }
        running = true
        scope.launch {
            val version = try {
                pageWork { fileWorkflow.privateKeyImportVersion(uri) }
            } catch (_: Exception) {
                0
            } finally {
                running = false
            }
            if (pendingPrivateImportUri != uri) return@launch
            when (version) {
                1, 2 -> legacyImportVersion = version
                else -> passwordPrompt = PasswordPrompt.IMPORT_PRIVATE_KEY
            }
        }
    }

    val importKeyLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val action = pendingKeyImport
        pendingKeyImport = null
        if (uri == null || action == null) {
            pendingPrivateImportUri = null
            showSnackbar(R.string.snackbar_operation_cancelled)
        } else if (action == PendingKeyImport.PUBLIC_KEY) {
            // This replaces the device's own key, not a contact: confirm it.
            if (keyState.fingerprint != null || keyState.privateKeyExists) {
                pendingPublicImportUri = uri
                confirmPublicKeyReplacement = true
            } else {
                importPublicKeyFrom(uri, null)
            }
        } else {
            pendingPrivateImportUri = uri
            if (keyState.privateKeyExists) {
                confirmPrivateKeyReplacement = true
            } else {
                continuePrivateImport()
            }
        }
    }

    val selectTemporaryPublicKeyLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) {
            showSnackbar(R.string.snackbar_operation_cancelled)
        } else if (!running) {
            running = true
            scope.launch {
                val outcome = try {
                    pageWork {
                        fileWorkflow.stageTemporaryPublicKey(
                            uri,
                            fileWorkflow.describe(uri).displayName,
                        )
                    }
                } catch (_: Exception) {
                    null
                } finally {
                    running = false
                }
                if (outcome?.code == NativeBridge.RESULT_SUCCESS &&
                    outcome.key != null
                ) {
                    publicKeyAwaitingConfirmation = outcome.key
                } else {
                    outcome?.key?.let { key ->
                        pageWork {
                            fileWorkflow.discardTemporaryPublicKey(key)
                        }
                    }
                    reportFailure(
                        R.string.operation_select_temporary_public_key,
                        outcome?.code ?: LocalKeyManager.RESULT_STORAGE_ERROR,
                    )
                }
            }
        }
    }

    val importContactLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null && !running) {
            running = true
            scope.launch {
                try {
                    val outcome = pageWork {
                        fileWorkflow.stageTemporaryPublicKey(uri, fileWorkflow.describe(uri).displayName)
                    }
                    val staged = outcome.key
                    if (outcome.code == NativeBridge.RESULT_SUCCESS && staged != null) {
                        contactUpgrades = pageWork { publicKeyContacts.upgradeTarget(staged) }
                        contactAwaitingSave = staged
                    } else {
                        reportFailure(R.string.operation_save_contact, outcome.code)
                    }
                } catch (_: Exception) {
                    reportFailure(R.string.operation_save_contact, LocalKeyManager.RESULT_STORAGE_ERROR)
                } finally {
                    running = false
                }
            }
        }
    }

    val selectTemporaryPrivateKeyLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) {
            showSnackbar(R.string.snackbar_operation_cancelled)
        } else if (!running) {
            running = true
            scope.launch {
                val outcome = try {
                    pageWork {
                        fileWorkflow.stageTemporaryPrivateKey(
                            uri,
                            fileWorkflow.describe(uri).displayName,
                        )
                    }
                } catch (_: Exception) {
                    null
                } finally {
                    running = false
                }
                if (outcome?.code == NativeBridge.RESULT_SUCCESS &&
                    outcome.key != null
                ) {
                    pendingTemporaryPrivateKey = outcome.key
                    passwordPrompt = PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY
                } else {
                    outcome?.key?.let { key ->
                        pageWork {
                            fileWorkflow.discardPendingTemporaryPrivateKey(key)
                        }
                    }
                    reportFailure(
                        R.string.operation_select_temporary_private_key,
                        outcome?.code ?: LocalKeyManager.RESULT_STORAGE_ERROR,
                    )
                }
            }
        }
    }

    /**
     * Writes the prepared plaintext to [destination]. [folderName] is set when
     * the file was created in the decrypt folder; it is removed again when the
     * output fails or is cancelled. A failed folder write keeps the plaintext
     * and runs [askInstead], so the save dialog can still take it.
     */
    fun commitDecryption(destination: Uri, folderName: String?, askInstead: (() -> Unit)? = null) {
        val prepared = preparedDecryption
        preparedDecryption = null
        val created = folderName != null
        if (prepared == null) {
            decryptionPreparationProgress = null
            if (created) scope.launch { pageWork { decryptFolderAccess.delete(destination) } }
            reportFailure(
                R.string.operation_decrypt_file,
                LocalKeyManager.RESULT_STORAGE_ERROR,
            )
            return
        }
        val initial = decryptionPreparationProgress
        decryptionPreparationProgress = null
        val tracker = beginProgress(R.string.operation_decrypt_file)
        scope.launch {
            var destinationName = selectedDocument?.displayName
                ?: context.getString(R.string.default_selected_filename)
            val result = try {
                pageWork {
                    destinationName = fileWorkflow.describe(destination).displayName
                    fileWorkflow.commitPreparedDecryption(
                        prepared,
                        destination,
                        tracker,
                        keepOnFailure = created,
                    )
                }
            } catch (_: Exception) {
                LocalKeyManager.RESULT_STORAGE_ERROR
            } finally {
                endProgress(tracker)
            }
            if (created && result != NativeBridge.RESULT_SUCCESS) {
                pageWork { decryptFolderAccess.delete(destination) }
                if (result != NativeBridge.RESULT_CANCELLED &&
                    result != NativeBridge.RESULT_INVALID_ARGUMENT &&
                    askInstead != null
                ) {
                    // The plaintext is still staged: offer the save dialog.
                    preparedDecryption = prepared
                    decryptionPreparationProgress = initial
                    showSnackbar(R.string.snackbar_decrypt_folder_unavailable)
                    askInstead()
                    return@launch
                }
            }
            val combined = combineProgress(initial, tracker.snapshot())
            reportFileResult(
                R.string.operation_decrypt_file,
                result,
                combined,
                destinationName,
                listOfNotNull(
                    folderName?.let {
                        OperationResultDetail(R.string.completion_folder, it)
                    },
                ) + signatureDetails(context, prepared.signature, prepared.signerLabel),
            )
        }
    }

    val createOutputLauncher = rememberLauncherForActivityResult(
        SaveDocumentContract(),
    ) { destination ->
        val action = pendingOutputAction
        pendingOutputAction = null

        if (destination == null || action == null) {
            when (action) {
                PendingOutputAction.ENCRYPT_FILE -> {
                    transitionInputSelection(
                        InputSelectionEvent.OPERATION_CANCELLED,
                    )
                    val abandoned = preparedEncryption
                    preparedEncryption = null
                    encryptionPreparationProgress = null
                    running = true
                    scope.launch {
                        try {
                            pageWork {
                                fileWorkflow.discardPreparedEncryption(abandoned)
                            }
                        } finally {
                            running = false
                            showSnackbar(R.string.snackbar_operation_cancelled)
                        }
                    }
                }

                PendingOutputAction.SAVE_DECRYPTED_FILE -> {
                    transitionInputSelection(
                        InputSelectionEvent.OPERATION_CANCELLED,
                    )
                    val abandoned = preparedDecryption
                    preparedDecryption = null
                    decryptionPreparationProgress = null
                    running = true
                    scope.launch {
                        try {
                            pageWork {
                                fileWorkflow.discardPreparedDecryption(abandoned)
                            }
                        } finally {
                            running = false
                            showSnackbar(R.string.snackbar_operation_cancelled)
                        }
                    }
                }

                PendingOutputAction.EXPORT_LEGACY_PRIVATE_KEY -> {
                    val abandoned = preparedKeyExport
                    preparedKeyExport = null
                    scope.launch {
                        pageWork { fileWorkflow.discardKeyExport(abandoned) }
                        showSnackbar(R.string.snackbar_operation_cancelled)
                    }
                }

                PendingOutputAction.EXPORT_PUBLIC_KEY,
                PendingOutputAction.EXPORT_PRIVATE_KEY,
                PendingOutputAction.EXPORT_LEGACY_PUBLIC_KEY,
                null -> showSnackbar(R.string.snackbar_operation_cancelled)
            }
            return@rememberLauncherForActivityResult
        }

        var destinationName = selectedDocument?.displayName
            ?: context.getString(R.string.default_selected_filename)

        when (action) {
            PendingOutputAction.ENCRYPT_FILE -> {
                val prepared = preparedEncryption
                val operation = preparedEncryptionOperation
                preparedEncryption = null
                if (prepared == null) {
                    encryptionPreparationProgress = null
                    reportFailure(
                        operation,
                        LocalKeyManager.RESULT_STORAGE_ERROR,
                    )
                } else {
                    val initial = encryptionPreparationProgress
                    encryptionPreparationProgress = null
                    val tracker = beginProgress(operation)
                    scope.launch {
                        val result = try {
                            pageWork {
                                destinationName = fileWorkflow.describe(destination).displayName
                                fileWorkflow.commitPreparedEncryption(
                                    prepared,
                                    destination,
                                    tracker,
                                )
                            }
                        } catch (_: Exception) {
                            LocalKeyManager.RESULT_STORAGE_ERROR
                        } finally {
                            endProgress(tracker)
                        }
                        val combined = combineProgress(initial, tracker.snapshot())
                        reportFileResult(
                            operation,
                            result,
                            combined,
                            destinationName,
                            listOf(
                                if (prepared.signed) {
                                    OperationResultDetail(
                                        R.string.completion_signature,
                                        context.getString(R.string.signature_signed),
                                    )
                                } else {
                                    OperationResultDetail(
                                        R.string.completion_signature,
                                        context.getString(R.string.signature_unsigned) + " · " +
                                            context.getString(R.string.unsigned_warning),
                                        warning = true,
                                    )
                                },
                            ),
                        )
                    }
                }
            }

            PendingOutputAction.SAVE_DECRYPTED_FILE -> commitDecryption(destination, null)

            PendingOutputAction.EXPORT_PUBLIC_KEY -> {
                runKeyOperation(
                    operationResource = R.string.operation_export_public_key,
                    completionDetails = { state ->
                        keyCompletionDetails(
                            destinationName,
                            state.fingerprint,
                        )
                    },
                ) {
                    destinationName = fileWorkflow.describe(destination).displayName
                    fileWorkflow.exportPublicKey(destination)
                }
            }

            PendingOutputAction.EXPORT_LEGACY_PUBLIC_KEY -> {
                runKeyOperation(
                    operationResource = R.string.operation_export_legacy_public_key,
                    completionDetails = { state ->
                        keyCompletionDetails(destinationName, state.legacyFingerprint)
                    },
                ) {
                    destinationName = fileWorkflow.describe(destination).displayName
                    fileWorkflow.exportLegacyPublicKey(destination)
                }
            }

            PendingOutputAction.EXPORT_PRIVATE_KEY -> {
                runKeyOperation(
                    operationResource = R.string.operation_export_private_key,
                    completionDetails = {
                        keyCompletionDetails(destinationName)
                    },
                ) {
                    destinationName = fileWorkflow.describe(destination).displayName
                    fileWorkflow.exportEncryptedPrivateKey(destination)
                }
            }

            PendingOutputAction.EXPORT_LEGACY_PRIVATE_KEY -> {
                val prepared = preparedKeyExport
                preparedKeyExport = null
                runKeyOperation(
                    operationResource = R.string.operation_export_legacy_private_key,
                    completionDetails = {
                        keyCompletionDetails(destinationName)
                    },
                ) {
                    destinationName = fileWorkflow.describe(destination).displayName
                    if (prepared == null) {
                        NativeBridge.RESULT_INVALID_ARGUMENT
                    } else {
                        fileWorkflow.commitKeyExport(prepared, destination)
                    }
                }
            }
        }
    }

    /** Signs with this device's identity key when [signingPassword] is given; takes ownership of it. */
    fun prepareEncryption(source: SelectedDocument, signingPassword: ByteArray?) {
        val pick = recipientPick
        recipientPick = null
        if (pick == null) {
            signingPassword?.fill(0)
            return
        }
        val tracker = beginProgress(R.string.operation_encrypt_file)
        scope.launch {
            // One-off key files come after this device's key and before the contacts.
            var recipients = pick.extras
            try {
                if (pick.contactIds.isNotEmpty()) {
                    // Every selected contact is re-read and verified; one failure stops all.
                    val staged = pageWork { publicKeyContacts.stageRecipients(pick.contactIds) }
                    if (staged.code != NativeBridge.RESULT_SUCCESS || staged.keys.isEmpty()) {
                        reportRecipientFailure(staged.code, staged.failedId)
                        return@launch
                    }
                    recipients = pick.extras + staged.keys
                }
                val chosen = recipients
                recipients = emptyList()
                val outcome = pageWork {
                    fileWorkflow.prepareEncryptionForSelection(
                        source.uri,
                        tracker,
                        pick.own,
                        chosen,
                        signingPassword?.copyOf(),
                        recordName = signatureSettings.recordOriginalName,
                    )
                }
                val finalProgress = tracker.snapshot()
                if (outcome.code == NativeBridge.RESULT_SUCCESS &&
                    outcome.prepared != null
                ) {
                    outcome.prepared.signed = signingPassword != null
                    preparedEncryption = outcome.prepared
                    preparedEncryptionOperation = R.string.operation_encrypt_file
                    encryptionPreparationProgress = finalProgress
                    pendingOutputAction = PendingOutputAction.ENCRYPT_FILE
                    createOutputLauncher.launch(
                        encryptedDocumentRequest(
                            source.displayName,
                            context.getString(R.string.default_selected_filename),
                        ),
                    )
                } else {
                    pageWork {
                        fileWorkflow.discardPreparedEncryption(outcome.prepared)
                    }
                    reportFileResult(
                        R.string.operation_encrypt_file,
                        outcome.code,
                        finalProgress,
                        source.displayName,
                    )
                    // Core reports a wrong signing password as a general error.
                    if (signingPassword != null && outcome.code == NativeBridge.RESULT_CORE_ERROR) {
                        reportFailureReason(R.string.operation_encrypt_file, R.string.error_reason_sign)
                    }
                }
            } catch (_: Exception) {
                val abandoned = preparedEncryption
                preparedEncryption = null
                encryptionPreparationProgress = null
                pageWork {
                    fileWorkflow.discardPreparedEncryption(abandoned)
                }
                reportFailure(
                    R.string.operation_encrypt_file,
                    LocalKeyManager.RESULT_STORAGE_ERROR,
                )
            } finally {
                signingPassword?.fill(0)
                // Snapshots not handed to the workflow (which deletes its own) are deleted here.
                val leftover = recipients
                if (leftover.isNotEmpty()) pageWork { leftover.forEach { fileWorkflow.discardTemporaryPublicKey(it) } }
                endProgress(tracker)
            }
        }
    }

    /**
     * Opens the selected encrypted file with this device's own key and
     * encrypts it again for the ticked recipients, signed unless signing is
     * off. Saved like an encryption. Takes ownership of [password].
     */
    fun prepareReencryption(source: SelectedDocument, password: ByteArray) {
        val pick = recipientPick
        recipientPick = null
        if (pick == null) {
            password.fill(0)
            return
        }
        val tracker = beginProgress(R.string.operation_reencrypt_file)
        val requireSignature = signatureSettings.requireSignature
        val unsigned = signatureSettings.unsignedEncryption
        val recordName = signatureSettings.recordOriginalName
        scope.launch {
            var recipients = pick.extras
            try {
                if (pick.contactIds.isNotEmpty()) {
                    val staged = pageWork { publicKeyContacts.stageRecipients(pick.contactIds) }
                    if (staged.code != NativeBridge.RESULT_SUCCESS || staged.keys.isEmpty()) {
                        reportRecipientFailure(staged.code, staged.failedId)
                        return@launch
                    }
                    recipients = pick.extras + staged.keys
                }
                val chosen = recipients
                recipients = emptyList()
                val outcome = pageWork {
                    // Saved identity contacts are the trusted signers, as for Decrypt.
                    val signers = try {
                        publicKeyContacts.stageSigners()
                    } catch (_: Exception) {
                        null
                    }
                    fileWorkflow.prepareReencryption(
                        source.uri,
                        password.copyOf(),
                        tracker,
                        pick.own,
                        chosen,
                        signers?.keys.orEmpty(),
                        requireSignature,
                        unsigned,
                        recordName,
                    )
                }
                val finalProgress = tracker.snapshot()
                if (outcome.code == NativeBridge.RESULT_SUCCESS && outcome.prepared != null) {
                    preparedEncryption = outcome.prepared
                    preparedEncryptionOperation = R.string.operation_reencrypt_file
                    encryptionPreparationProgress = finalProgress
                    pendingOutputAction = PendingOutputAction.ENCRYPT_FILE
                    createOutputLauncher.launch(
                        reencryptedDocumentRequest(
                            source.displayName,
                            context.getString(R.string.default_selected_filename),
                        ),
                    )
                } else {
                    pageWork { fileWorkflow.discardPreparedEncryption(outcome.prepared) }
                    reportFileResult(
                        R.string.operation_reencrypt_file,
                        outcome.code,
                        finalProgress,
                        source.displayName,
                    )
                }
            } catch (_: Exception) {
                val abandoned = preparedEncryption
                preparedEncryption = null
                encryptionPreparationProgress = null
                pageWork { fileWorkflow.discardPreparedEncryption(abandoned) }
                reportFailure(R.string.operation_reencrypt_file, LocalKeyManager.RESULT_STORAGE_ERROR)
            } finally {
                password.fill(0)
                val leftover = recipients
                if (leftover.isNotEmpty()) pageWork { leftover.forEach { fileWorkflow.discardTemporaryPublicKey(it) } }
                endProgress(tracker)
            }
        }
    }

    fun prepareDecryption(password: ByteArray) {
        val source = selectedDocument
        val selectedKey = temporaryPrivateKey
        if (source == null) {
            password.fill(0)
            reportFailureReason(
                R.string.operation_decrypt_file,
                R.string.error_select_file_first,
            )
            return
        }
        val tracker = beginProgress(R.string.operation_decrypt_file)
        val requireSignature = signatureSettings.requireSignature
        scope.launch {
            var saveRequest: SaveDocumentRequest? = null
            try {
                // The labels Core's signer list was staged with: the contacts
                // shown on the page may have changed during the decryption.
                var signerLabels = emptyList<String>()
                val outcome = pageWork {
                    // Saved identity contacts are the trusted signers; Core decides.
                    val signers = try {
                        publicKeyContacts.stageSigners()
                    } catch (_: Exception) {
                        null
                    }
                    signerLabels = signers?.labels.orEmpty()
                    fileWorkflow.prepareDecryption(
                        source.uri,
                        password,
                        tracker,
                        selectedKey,
                        signers?.keys.orEmpty(),
                        requireSignature,
                    )
                }
                if (temporaryPrivateKey === selectedKey) {
                    temporaryPrivateKey = null
                }
                val finalProgress = tracker.snapshot()
                if (outcome.code == NativeBridge.RESULT_SUCCESS &&
                    outcome.prepared != null
                ) {
                    outcome.prepared.signature = outcome.signature
                    outcome.prepared.signerLabel = outcome.signature?.trustedContact
                        ?.let { signerLabels.getOrNull(it) }
                    preparedDecryption = outcome.prepared
                    decryptionPreparationProgress = finalProgress
                    saveRequest = decryptedDocumentRequest(
                        source.displayName,
                        context.getString(R.string.default_selected_filename),
                        context.getString(R.string.default_decrypted_filename),
                        outcome.signature?.originalName,
                    )
                } else {
                    pageWork {
                        fileWorkflow.discardPreparedDecryption(outcome.prepared)
                    }
                    reportFileResult(
                        R.string.operation_decrypt_file,
                        outcome.code,
                        finalProgress,
                        source.displayName,
                    )
                }
            } catch (_: Exception) {
                pageWork {
                    fileWorkflow.discardTemporaryPrivateKey(selectedKey)
                }
                if (temporaryPrivateKey === selectedKey) {
                    temporaryPrivateKey = null
                }
                val abandoned = preparedDecryption
                preparedDecryption = null
                decryptionPreparationProgress = null
                pageWork {
                    fileWorkflow.discardPreparedDecryption(abandoned)
                }
                reportFailure(
                    R.string.operation_decrypt_file,
                    LocalKeyManager.RESULT_STORAGE_ERROR,
                )
            } finally {
                password.fill(0)
                endProgress(tracker)
            }
            val request = saveRequest ?: return@launch
            if (preparedDecryption == null) return@launch
            // The set folder takes the file under a free name; without one,
            // or when the folder cannot be written, the save dialog asks.
            val folder = decryptFolder
            if (folder != null) {
                val created = try {
                    pageWork { decryptFolderAccess.create(folder, request) }
                } catch (_: Exception) {
                    null
                }
                if (created != null) {
                    commitDecryption(
                        created,
                        decryptFolderName ?: context.getString(R.string.settings_decrypt_folder_title),
                    ) {
                        pendingOutputAction = PendingOutputAction.SAVE_DECRYPTED_FILE
                        createOutputLauncher.launch(request)
                    }
                    return@launch
                }
                showSnackbar(R.string.snackbar_decrypt_folder_unavailable)
            }
            pendingOutputAction = PendingOutputAction.SAVE_DECRYPTED_FILE
            createOutputLauncher.launch(request)
        }
    }

    // This page's cache starts empty; PageCache removes earlier pages' files
    // only after their operations have returned.
    LaunchedEffect(Unit) {
        pageWork {
            keyManager.cleanupExpiredCandidates()
            fileWorkflow.cleanupExpiredOutputBackups()
        }
        refreshState()
    }

    if (showGeneratePasswordDialog) {
        GeneratePasswordDialog(
            onDismiss = {
                showGeneratePasswordDialog = false
                replaceKeypair = false
            },
            onConfirm = { password, savePassword ->
                showGeneratePasswordDialog = false
                val replace = replaceKeypair
                replaceKeypair = false
                runKeyOperation(
                    operationResource = R.string.operation_generate_keypair,
                    sensitiveInput = password,
                    passwordToSave = if (savePassword) password.copyOf() else null,
                    completionDetails = { state ->
                        keyCompletionDetails(
                            context.getString(
                                R.string.completion_keypair_files,
                                context.getString(
                                    R.string.default_public_key_filename,
                                ),
                                context.getString(
                                    R.string.default_private_key_filename,
                                ),
                            ),
                            state.fingerprint,
                        )
                    },
                ) {
                    keyManager.generateKeypair(password, replace)
                }
            },
        )
    }

    if (showChangePasswordDialog) {
        ChangePasswordDialog(
            passwordManager = PasswordManagerOptions(
                credentialIds = setOfNotNull(
                    PasswordManagerCredentials.credentialId(keyState.fingerprint),
                    keyState.legacyFingerprint?.let(PasswordManagerCredentials::credentialId),
                ),
                offerSave = true,
            ),
            onDismiss = { showChangePasswordDialog = false },
            onConfirm = { current, password, savePassword ->
                showChangePasswordDialog = false
                // runKeyOperation clears the new password; the operation owns the current one.
                if (running) current.fill(0)
                runKeyOperation(
                    operationResource = R.string.operation_change_password,
                    sensitiveInput = password,
                    passwordToSave = if (savePassword) password.copyOf() else null,
                    completionDetails = {
                        keyCompletionDetails(
                            context.getString(R.string.default_private_key_filename),
                        )
                    },
                ) {
                    keyManager.changePassword(current, password.copyOf())
                }
            },
        )
    }

    passwordPrompt?.let { prompt ->
        val title = when (prompt) {
            PasswordPrompt.CHECK_PRIVATE_KEY -> R.string.check_password_title
            PasswordPrompt.IMPORT_PRIVATE_KEY -> R.string.import_password_title
            PasswordPrompt.IMPORT_PUBLIC_KEY -> R.string.import_public_key_password_title
            PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY ->
                R.string.select_temporary_private_key_password_title
            PasswordPrompt.DECRYPT_FILE -> R.string.decrypt_password_title
            PasswordPrompt.SIGN_ENCRYPTION -> R.string.sign_password_title
            PasswordPrompt.REENCRYPT_FILE -> R.string.reencrypt_password_title
            PasswordPrompt.UPGRADE_KEY -> R.string.upgrade_password_title
            PasswordPrompt.EXPORT_LEGACY_PRIVATE_KEY -> R.string.export_legacy_private_password_title
        }
        val message = when (prompt) {
            PasswordPrompt.CHECK_PRIVATE_KEY -> R.string.check_password_message
            PasswordPrompt.IMPORT_PRIVATE_KEY -> R.string.import_password_message
            PasswordPrompt.IMPORT_PUBLIC_KEY -> R.string.import_public_key_password_message
            PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY ->
                R.string.select_temporary_private_key_password_message
            PasswordPrompt.DECRYPT_FILE -> R.string.decrypt_password_message
            PasswordPrompt.SIGN_ENCRYPTION -> R.string.sign_password_message
            PasswordPrompt.REENCRYPT_FILE -> R.string.reencrypt_password_message
            PasswordPrompt.UPGRADE_KEY -> R.string.upgrade_password_message
            PasswordPrompt.EXPORT_LEGACY_PRIVATE_KEY -> R.string.export_legacy_private_password_message
        }
        val label = if (prompt == PasswordPrompt.DECRYPT_FILE) {
            R.string.decrypt_password_label
        } else {
            R.string.password_label
        }
        // Every prompt but the temporary key asks for a NekoKEM private key's
        // password: the one on this device, or the one being imported.
        val passwordManager = when (prompt) {
            PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY -> null
            PasswordPrompt.IMPORT_PRIVATE_KEY -> PasswordManagerOptions(
                credentialIds = null,
                offerSave = true,
            )
            // Upgrading to an identity key changes the fingerprint and keeps
            // the password, so an entry saved under the 4.x fingerprint still fits.
            else -> PasswordManagerOptions(
                credentialIds = setOfNotNull(
                    PasswordManagerCredentials.credentialId(keyState.fingerprint),
                    keyState.legacyFingerprint?.let(PasswordManagerCredentials::credentialId),
                ),
                offerSave = prompt == PasswordPrompt.CHECK_PRIVATE_KEY,
            )
        }
        SinglePasswordDialog(
            titleResource = title,
            messageResource = message,
            labelResource = label,
            passwordManager = passwordManager,
            onDismiss = {
                if (prompt == PasswordPrompt.IMPORT_PRIVATE_KEY) {
                    pendingPrivateImportUri = null
                    privateImportChoice = LegacyImport.NONE
                } else if (prompt == PasswordPrompt.IMPORT_PUBLIC_KEY) {
                    pendingPublicImportUri = null
                } else if (
                    prompt == PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY
                ) {
                    val abandoned = pendingTemporaryPrivateKey
                    pendingTemporaryPrivateKey = null
                    scope.launch { pageWork { fileWorkflow.discardPendingTemporaryPrivateKey(abandoned) } }
                } else if (prompt == PasswordPrompt.SIGN_ENCRYPTION ||
                    prompt == PasswordPrompt.REENCRYPT_FILE
                ) {
                    cancelRecipientPick()
                }
                passwordPrompt = null
            },
            onConfirm = { password, savePassword ->
                passwordPrompt = null
                when (prompt) {
                    PasswordPrompt.CHECK_PRIVATE_KEY -> runKeyOperation(
                        operationResource = R.string.operation_check_password,
                        sensitiveInput = password,
                        passwordToSave = if (savePassword) password.copyOf() else null,
                        completionDetails = {
                            keyCompletionDetails(
                                context.getString(
                                    R.string.default_private_key_filename,
                                ),
                            )
                        },
                    ) {
                        keyManager.checkPassword(password)
                    }

                    PasswordPrompt.IMPORT_PRIVATE_KEY -> {
                        val uri = pendingPrivateImportUri
                        val legacy = privateImportChoice
                        pendingPrivateImportUri = null
                        privateImportChoice = LegacyImport.NONE
                        if (uri == null) {
                            password.fill(0)
                            showSnackbar(R.string.snackbar_operation_cancelled)
                        } else {
                            var displayName = context.getString(R.string.default_private_key_filename)
                            runKeyOperation(
                                operationResource =
                                    R.string.operation_import_private_key,
                                sensitiveInput = password,
                                passwordToSave = if (savePassword) password.copyOf() else null,
                                completionDetails = { state ->
                                    // An upgraded 4.x key has a new public key.
                                    if (legacy == LegacyImport.UPGRADE) {
                                        keyCompletionDetails(displayName, state.fingerprint)
                                    } else {
                                        keyCompletionDetails(displayName)
                                    }
                                },
                            ) {
                                displayName = fileWorkflow.describe(uri).displayName
                                fileWorkflow.importEncryptedPrivateKey(uri, password, legacy)
                            }
                        }
                    }

                    PasswordPrompt.IMPORT_PUBLIC_KEY -> {
                        val uri = pendingPublicImportUri
                        pendingPublicImportUri = null
                        if (uri == null) {
                            password.fill(0)
                            showSnackbar(R.string.snackbar_operation_cancelled)
                        } else {
                            importPublicKeyFrom(uri, password)
                        }
                    }

                    PasswordPrompt.SELECT_TEMPORARY_PRIVATE_KEY -> {
                        val pending = pendingTemporaryPrivateKey
                        pendingTemporaryPrivateKey = null
                        if (pending == null) {
                            password.fill(0)
                            showSnackbar(R.string.snackbar_operation_cancelled)
                        } else {
                            running = true
                            scope.launch {
                                val outcome = try {
                                    pageWork {
                                        fileWorkflow.validateTemporaryPrivateKey(
                                            pending,
                                            password,
                                        )
                                    }
                                } catch (_: Exception) {
                                    null
                                } finally {
                                    password.fill(0)
                                    running = false
                                }
                                if (outcome?.code ==
                                    NativeBridge.RESULT_SUCCESS &&
                                    outcome.key != null
                                ) {
                                    val previous = temporaryPrivateKey
                                    pageWork {
                                        fileWorkflow.discardTemporaryPrivateKey(
                                            previous,
                                        )
                                    }
                                    temporaryPrivateKey = outcome.key
                                    transitionInputSelection(
                                        InputSelectionEvent.KEY_SELECTION_CHANGED,
                                    )
                                    showSnackbar(
                                        R.string.snackbar_temporary_private_key_selected,
                                    )
                                } else {
                                    outcome?.key?.let { key ->
                                        pageWork {
                                            fileWorkflow.discardTemporaryPrivateKey(
                                                key,
                                            )
                                        }
                                    }
                                    reportFailure(
                                        R.string.operation_select_temporary_private_key,
                                        outcome?.code
                                            ?: LocalKeyManager.RESULT_STORAGE_ERROR,
                                    )
                                }
                            }
                        }
                    }

                    PasswordPrompt.DECRYPT_FILE -> prepareDecryption(password)

                    PasswordPrompt.SIGN_ENCRYPTION -> {
                        val source = selectedDocument
                        if (source == null) {
                            password.fill(0)
                            reportFailureReason(R.string.operation_encrypt_file, R.string.error_select_file_first)
                        } else {
                            prepareEncryption(source, password)
                        }
                    }

                    PasswordPrompt.REENCRYPT_FILE -> {
                        val source = selectedDocument
                        if (source == null) {
                            password.fill(0)
                            cancelRecipientPick()
                            reportFailureReason(R.string.operation_reencrypt_file, R.string.error_select_file_first)
                        } else {
                            prepareReencryption(source, password)
                        }
                    }

                    PasswordPrompt.UPGRADE_KEY -> runKeyOperation(
                        operationResource = R.string.operation_upgrade_key,
                        sensitiveInput = password,
                        completionDetails = { state ->
                            keyCompletionDetails(
                                context.getString(R.string.default_public_key_filename),
                                state.fingerprint,
                            )
                        },
                    ) {
                        keyManager.upgradeToIdentityKeys(password.copyOf())
                    }

                    PasswordPrompt.EXPORT_LEGACY_PRIVATE_KEY -> {
                        // The copy is written first, so the password is cleared
                        // before the save dialog opens.
                        running = true
                        scope.launch {
                            val outcome = try {
                                pageWork { fileWorkflow.prepareLegacyPrivateKeyExport(password) }
                            } catch (_: Exception) {
                                null
                            } finally {
                                password.fill(0)
                                running = false
                            }
                            if (outcome?.code == NativeBridge.RESULT_SUCCESS && outcome.prepared != null) {
                                preparedKeyExport = outcome.prepared
                                pendingOutputAction = PendingOutputAction.EXPORT_LEGACY_PRIVATE_KEY
                                createOutputLauncher.launch(legacyPrivateKeyExportRequest())
                            } else {
                                reportFailure(
                                    R.string.operation_export_legacy_private_key,
                                    outcome?.code ?: LocalKeyManager.RESULT_STORAGE_ERROR,
                                )
                            }
                        }
                    }
                }
            },
        )
    }

    recipientPick?.takeIf { it.open }?.let { pick ->
        RecipientPickerDialog(
            state = contactsState,
            ownAvailable = keyState.fingerprint != null,
            own = pick.own,
            selected = pick.contactIds,
            extras = pick.extras,
            onToggleOwn = { recipientPick = pick.copy(own = !pick.own) },
            onToggleContact = { contact ->
                recipientPick = pick.copy(
                    contactIds = if (contact.id in pick.contactIds) pick.contactIds - contact.id else pick.contactIds + contact.id,
                )
            },
            onRemoveExtra = { key ->
                recipientPick = pick.copy(extras = pick.extras - key)
                scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(key) } }
            },
            onAddFile = { selectTemporaryPublicKeyLauncher.launch(arrayOf(ANY_MIME_TYPE)) },
            onConfirm = {
                val chosen = pick.contactIds.mapNotNull { id -> contactsState.contacts.firstOrNull { it.id == id } }
                confirmVerified(chosen) {
                    val source = selectedDocument
                    recipientPick = pick.copy(open = false)
                    when {
                        source == null -> {
                            cancelRecipientPick()
                            reportFailureReason(
                                if (pick.reencrypt) R.string.operation_reencrypt_file else R.string.operation_encrypt_file,
                                R.string.error_select_file_first,
                            )
                        }
                        // Opening the file always needs this device's private key.
                        pick.reencrypt -> passwordPrompt = PasswordPrompt.REENCRYPT_FILE
                        signatureSettings.unsignedEncryption -> prepareEncryption(source, null)
                        else -> passwordPrompt = PasswordPrompt.SIGN_ENCRYPTION
                    }
                }
            },
            onDismiss = { cancelRecipientPick() },
        )
    }

    publicKeyAwaitingConfirmation?.let { candidate ->
        AppAlertDialog(
            onDismissRequest = {
                publicKeyAwaitingConfirmation = null
                scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(candidate) } }
            },
            title = {
                Text(stringResource(R.string.confirm_temporary_public_key_title))
            },
            text = {
                Text(
                    stringResource(
                        R.string.confirm_temporary_public_key_message,
                        candidate.displayName,
                        candidate.fingerprint,
                    ),
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = {
                DialogButton(
                    text = stringResource(R.string.action_use_key),
                    onClick = {
                        publicKeyAwaitingConfirmation = null
                        // The confirmed file joins the recipients ticked in Encrypt's dialog.
                        val pick = recipientPick
                        if (pick == null || pick.extras.any { it.fingerprint == candidate.fingerprint }) {
                            scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(candidate) } }
                        } else {
                            recipientPick = pick.copy(extras = pick.extras + candidate)
                        }
                    },
                )
            },
            dismissButton = {
                DialogButton(
                    text = stringResource(R.string.action_cancel),
                    onClick = {
                        publicKeyAwaitingConfirmation = null
                        scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(candidate) } }
                    },
                )
            },
        )
    }

    contactAwaitingSave?.let { candidate ->
        val existing = contactsState.contacts.firstOrNull { it.fingerprint == candidate.fingerprint }
        PublicKeyContactNoteDialog(
            displayName = candidate.displayName,
            fingerprint = candidate.fingerprint,
            initialNote = existing?.note.orEmpty(),
            editing = false,
            duplicate = existing != null,
            upgrades = contactUpgrades,
            onSave = { note ->
                val upgradeConfirmed = contactUpgrades != null
                contactAwaitingSave = null
                contactUpgrades = null
                runContactOperation(R.string.operation_save_contact, R.string.contact_saved) {
                    try { publicKeyContacts.save(candidate, note, upgradeConfirmed).code }
                    finally { fileWorkflow.discardTemporaryPublicKey(candidate) }
                }
            },
            onDismiss = {
                contactAwaitingSave = null
                contactUpgrades = null
                scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(candidate) } }
            },
        )
    }

    contactToEdit?.let { contact ->
        PublicKeyContactNoteDialog(
            displayName = contact.displayName,
            fingerprint = contact.fingerprint,
            initialNote = contact.note,
            editing = true,
            onSave = { note ->
                contactToEdit = null
                runContactOperation(R.string.operation_update_contact, R.string.contact_updated) {
                    publicKeyContacts.updateNote(contact.id, note).code
                }
            },
            onDismiss = { contactToEdit = null },
        )
    }

    if (showFingerprintQr) {
        val fingerprint = keyState.fingerprint
        if (fingerprint == null) {
            showFingerprintQr = false
        } else {
            FingerprintQrDialog(fingerprint, onDismiss = { showFingerprintQr = false })
        }
    }

    contactToScan?.let { contact ->
        FingerprintScanner(
            contact,
            onResult = { text ->
                contactToScan = null
                val outcome = fingerprintScanOutcome(text, contact)
                scanResult = contact to outcome
                if (outcome != FingerprintScanOutcome.NotNekoKEM) {
                    val matched = outcome == FingerprintScanOutcome.Match
                    scope.launch {
                        val code = pageWork { publicKeyContacts.setVerified(contact.id, contact.fingerprint, matched).code }
                        if (code != NativeBridge.RESULT_SUCCESS) {
                            scanResult = null
                            reportFailure(R.string.operation_verify_contact, code)
                        }
                        refreshState()
                    }
                }
            },
            onDismiss = { contactToScan = null },
        )
    }

    scanResult?.let { (contact, outcome) ->
        FingerprintScanResultDialog(
            contact,
            outcome,
            onRetry = {
                scanResult = null
                contactToScan = contact
            },
            onDismiss = { scanResult = null },
        )
    }

    contactToDelete?.let { contact ->
        DeletePublicKeyContactDialog(
            contact,
            onConfirm = {
                contactToDelete = null
                runContactOperation(R.string.operation_delete_contact, R.string.contact_deleted) {
                    publicKeyContacts.delete(contact.id)
                }
            },
            onDismiss = { contactToDelete = null },
        )
    }

    unverifiedUse?.let { (contacts, proceed) ->
        UnverifiedContactDialog(
            contacts,
            onConfirm = {
                unverifiedUse = null
                proceed()
            },
            onDismiss = { unverifiedUse = null },
        )
    }

    if (showContactPicker) {
        PublicKeyContactPicker(
            state = contactsState,
            selectedId = selectedContactId,
            onSelect = { contact ->
                showContactPicker = false
                confirmVerified(listOf(contact)) { selectContact(contact) }
            },
            onImport = {
                showContactPicker = false
                importContactLauncher.launch(arrayOf(ANY_MIME_TYPE))
            },
            onDismiss = { showContactPicker = false },
        )
    }

    pendingDelete?.let { target ->
        AppAlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text(stringResource(target.titleResource)) },
            text = { Text(stringResource(target.messageResource)) },
            confirmButton = {
                DialogButton(
                    text = stringResource(R.string.action_delete),
                    onClick = {
                        pendingDelete = null
                        val fileName = when (target) {
                            DeleteTarget.PUBLIC_KEY -> context.getString(
                                R.string.default_public_key_filename,
                            )
                            DeleteTarget.PRIVATE_KEY -> context.getString(
                                R.string.default_private_key_filename,
                            )
                            DeleteTarget.KEYPAIR -> context.getString(
                                R.string.completion_keypair_files,
                                context.getString(
                                    R.string.default_public_key_filename,
                                ),
                                context.getString(
                                    R.string.default_private_key_filename,
                                ),
                            )
                        }
                        runKeyOperation(
                            operationResource = target.operationResource,
                            completionDetails = {
                                keyCompletionDetails(fileName)
                            },
                        ) {
                            when (target) {
                                DeleteTarget.PUBLIC_KEY ->
                                    keyManager.deletePublicKey()
                                DeleteTarget.PRIVATE_KEY ->
                                    keyManager.deletePrivateKey()
                                DeleteTarget.KEYPAIR ->
                                    keyManager.deleteKeypair()
                            }
                        }
                    },
                )
            },
            dismissButton = {
                DialogButton(stringResource(R.string.action_cancel), onClick = { pendingDelete = null })
            },
        )
    }

    // Generation never replaces keys silently; replacing needs this confirmation.
    if (confirmKeypairReplacement) {
        AppAlertDialog(
            onDismissRequest = { confirmKeypairReplacement = false },
            title = { Text(stringResource(R.string.replace_keypair_title)) },
            text = { Text(stringResource(R.string.replace_keypair_message)) },
            confirmButton = {
                DialogButton(
                    text = stringResource(R.string.action_replace),
                    onClick = {
                        confirmKeypairReplacement = false
                        replaceKeypair = true
                        showGeneratePasswordDialog = true
                    },
                )
            },
            dismissButton = {
                DialogButton(stringResource(R.string.action_cancel), onClick = { confirmKeypairReplacement = false })
            },
        )
    }

    if (confirmPublicKeyReplacement) {
        val cancelPublicImport = {
            confirmPublicKeyReplacement = false
            pendingPublicImportUri = null
        }
        AppAlertDialog(
            onDismissRequest = cancelPublicImport,
            title = { Text(stringResource(R.string.replace_public_key_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.replace_public_key_message))
                    keyState.fingerprint?.let { current ->
                        Text(
                            stringResource(R.string.key_fingerprint_line, current),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (keyState.privateKeyExists) {
                        Text(stringResource(R.string.replace_public_key_pair_note))
                    }
                }
            },
            confirmButton = {
                DialogButton(
                    text = stringResource(R.string.action_replace),
                    onClick = {
                        confirmPublicKeyReplacement = false
                        val uri = pendingPublicImportUri
                        if (uri != null && keyState.privateKeyExists) {
                            passwordPrompt = PasswordPrompt.IMPORT_PUBLIC_KEY
                        } else if (uri != null) {
                            pendingPublicImportUri = null
                            importPublicKeyFrom(uri, null)
                        }
                    },
                )
            },
            dismissButton = {
                DialogButton(stringResource(R.string.action_cancel), onClick = cancelPublicImport)
            },
        )
    }

    if (confirmPrivateKeyReplacement) {
        AppAlertDialog(
            onDismissRequest = {
                confirmPrivateKeyReplacement = false
                pendingPrivateImportUri = null
            },
            title = { Text(stringResource(R.string.replace_private_key_title)) },
            text = { Text(stringResource(R.string.replace_private_key_message)) },
            confirmButton = {
                DialogButton(
                    text = stringResource(R.string.action_replace),
                    onClick = {
                        confirmPrivateKeyReplacement = false
                        continuePrivateImport()
                    },
                )
            },
            dismissButton = {
                DialogButton(
                    text = stringResource(R.string.action_cancel),
                    onClick = {
                        confirmPrivateKeyReplacement = false
                        pendingPrivateImportUri = null
                    },
                )
            },
        )
    }

    val legacyVersion = legacyImportVersion
    if (legacyVersion != 0) {
        // Asked before the password: such a file could be built to open under
        // several passwords, so only the user's own exported key belongs here.
        val canUpgrade = keyState.fingerprint != null && !keyState.canSign
        // A 4.x private key cannot belong to an identity key pair already here.
        val otherPair = legacyVersion == 1 && keyState.canSign
        val keepOrCancel: @Composable () -> Unit = {
            if (legacyVersion == 1) {
                DialogButton(
                    text = stringResource(R.string.action_legacy_keep),
                    onClick = {
                        legacyImportVersion = 0
                        confirmLegacyKeep = true
                    },
                )
            } else {
                DialogButton(
                    text = stringResource(R.string.action_cancel),
                    onClick = { cancelPrivateImport() },
                )
            }
        }
        AppAlertDialog(
            onDismissRequest = { cancelPrivateImport() },
            title = { Text(stringResource(R.string.legacy_import_title)) },
            text = {
                Text(
                    if (legacyVersion == 1) {
                        stringResource(R.string.legacy_import_v1_message) + "\n\n" + stringResource(
                            when {
                                otherPair -> R.string.legacy_import_v1_other_pair
                                canUpgrade -> R.string.legacy_import_v1_upgrade_note
                                else -> R.string.legacy_import_v1_needs_public
                            },
                        )
                    } else {
                        stringResource(R.string.legacy_import_v2_message)
                    },
                )
            },
            confirmButton = {
                if (otherPair) {
                    DialogButton(
                        text = stringResource(R.string.action_cancel),
                        onClick = { cancelPrivateImport() },
                    )
                } else if (legacyVersion == 1) {
                    DialogButton(
                        text = stringResource(R.string.action_legacy_upgrade),
                        enabled = canUpgrade,
                        onClick = {
                            legacyImportVersion = 0
                            privateImportChoice = LegacyImport.UPGRADE
                            passwordPrompt = PasswordPrompt.IMPORT_PRIVATE_KEY
                        },
                    )
                } else {
                    DialogButton(
                        text = stringResource(R.string.action_legacy_import),
                        onClick = {
                            legacyImportVersion = 0
                            privateImportChoice = LegacyImport.KEEP
                            passwordPrompt = PasswordPrompt.IMPORT_PRIVATE_KEY
                        },
                    )
                }
            },
            dismissButton = if (otherPair) null else keepOrCancel,
        )
    }

    if (confirmLegacyKeep) {
        // Kept as a 4.x key only after this warning was up for a few seconds.
        var wait by remember { mutableIntStateOf(LEGACY_KEEP_WAIT_SECONDS) }
        LaunchedEffect(Unit) {
            while (wait > 0) {
                delay(1000)
                wait -= 1
            }
        }
        AppAlertDialog(
            onDismissRequest = { cancelPrivateImport() },
            title = { Text(stringResource(R.string.legacy_import_keep_title)) },
            text = { Text(stringResource(R.string.legacy_import_keep_message)) },
            confirmButton = {
                DialogButton(
                    text = if (wait > 0) {
                        stringResource(R.string.action_legacy_keep_confirm_wait, wait)
                    } else {
                        stringResource(R.string.action_legacy_keep_confirm)
                    },
                    enabled = wait == 0,
                    destructive = true,
                    onClick = {
                        confirmLegacyKeep = false
                        privateImportChoice = LegacyImport.KEEP
                        passwordPrompt = PasswordPrompt.IMPORT_PRIVATE_KEY
                    },
                )
            },
            dismissButton = {
                DialogButton(
                    text = stringResource(R.string.action_cancel),
                    onClick = { cancelPrivateImport() },
                )
            },
        )
    }

    val progressOperation = activeProgressOperation
    val tracker = activeProgressTracker
    if (progressOperation != null && tracker != null) {
        OperationProgressDialog(
            operationResource = progressOperation,
            progress = progressSnapshot,
            cancelRequested = progressCancelRequested,
            onCancel = {
                progressCancelRequested = true
                tracker.cancel()
            },
        )
    }

    completedOperation?.let { result ->
        OperationCompletedDialog(
            operationResource = result.operationResource,
            details = result.details,
            progress = result.progress,
            onDismiss = { resetOperationState() },
        )
    }

    failedOperation?.let { failure ->
        OperationErrorDialog(
            operationResource = failure.operationResource,
            reason = failure.reason,
            onDismiss = { resetOperationState() },
        )
    }

    if (recoveryBackupCount > 0 && !recoveryWarningDismissed && !running) {
        AppAlertDialog(
            onDismissRequest = { recoveryWarningDismissed = true },
            title = { Text(stringResource(R.string.recovery_backups_title)) },
            text = { Text(stringResource(R.string.recovery_backups_message, recoveryBackupCount)) },
            confirmButton = {
                DialogButton(stringResource(R.string.action_close), onClick = { recoveryWarningDismissed = true })
            },
        )
    }

    fun updateSecureScreen(secure: Boolean) {
        if (ScreenSecurityStore.write(context, secure)) {
            secureScreen = secure
            context.findActivity()?.window?.let { ScreenSecurityStore.apply(it, secure) }
        } else {
            showSnackbar(R.string.error_settings_save)
        }
    }

    fun updateSignatureSettings(updated: SignatureSettings) {
        if (SignatureSettingsStore.write(context, updated)) {
            signatureSettings = updated
        } else {
            showSnackbar(R.string.error_settings_save)
        }
    }

    LaunchedEffect(decryptFolder, decryptFolderChecks) {
        val folder = decryptFolder
        decryptFolderName = if (folder == null) {
            null
        } else {
            try {
                pageWork {
                    if (decryptFolderAccess.hasAccess(folder)) decryptFolderAccess.displayName(folder) else null
                }
            } catch (_: Exception) {
                null
            }
        }
    }

    /** Sets or clears the decrypt folder, keeping exactly one persistable grant. */
    fun storeDecryptFolder(folder: Uri?) {
        val old = decryptFolder
        // Every pick takes the grant again: the same folder may have lost it.
        if (folder != null && !decryptFolderAccess.take(folder)) {
            showSnackbar(R.string.snackbar_decrypt_folder_unavailable)
            return
        }
        if (DecryptFolderStore.write(context, folder)) {
            if (old != null && old != folder) decryptFolderAccess.release(old)
            decryptFolder = folder
            decryptFolderChecks++
        } else {
            if (folder != null && folder != old) decryptFolderAccess.release(folder)
            showSnackbar(R.string.error_settings_save)
        }
    }

    val chooseDecryptFolderLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree(),
    ) { folder ->
        // Cancelling keeps whatever was set before.
        if (folder != null) storeDecryptFolder(folder)
    }

    fun storeUpdateSettings(updated: UpdateSettings): Boolean {
        if (!UpdateSettingsStore.write(context, updated)) return false
        updateSettings = updated
        return true
    }

    /** [manual] reports every outcome; an automatic check speaks only about a new version. */
    fun checkForUpdate(manual: Boolean) {
        if (updateChecking) return
        updateChecking = true
        scope.launch {
            val result = withContext(Dispatchers.IO) { Releases.check(currentVersion) }
            updateChecking = false
            val checked = UpdateSettingsStore.read(context)
            if (result != UpdateResult.Failed) {
                storeUpdateSettings(checked.copy(lastCheckMillis = System.currentTimeMillis()))
            }
            when (result) {
                is UpdateResult.Available ->
                    if (manual || result.release.version != checked.ignoredVersion) availableRelease = result.release
                UpdateResult.UpToDate -> if (manual) showSnackbar(R.string.update_up_to_date)
                UpdateResult.Failed -> if (manual) showSnackbar(R.string.update_failed)
            }
        }
    }

    // The prompt opens a window of its own, so the check waits until the page's window is up and focused.
    val windowInfo = LocalWindowInfo.current
    LaunchedEffect(Unit) {
        snapshotFlow { windowInfo.isWindowFocused }.first { it }
        if (UpdateSettingsStore.due(updateSettings, System.currentTimeMillis())) checkForUpdate(manual = false)
    }

    availableRelease?.let { release ->
        UpdateAvailableDialog(
            release = release,
            currentVersion = currentVersion,
            onOpen = {
                availableRelease = null
                try {
                    context.startActivity(
                        Intent(Intent.ACTION_VIEW, Uri.parse(release.pageUrl))
                            .addCategory(Intent.CATEGORY_BROWSABLE),
                    )
                } catch (_: ActivityNotFoundException) {
                    showSnackbar(R.string.error_open_release)
                }
            },
            onIgnore = {
                availableRelease = null
                if (!storeUpdateSettings(UpdateSettingsStore.read(context).copy(ignoredVersion = release.version))) {
                    showSnackbar(R.string.error_settings_save)
                }
            },
            onLater = { availableRelease = null },
        )
    }

    if (confirmUnsignedEncryption) {
        UnsignedEncryptionWarningDialog(
            onConfirm = {
                confirmUnsignedEncryption = false
                updateSignatureSettings(signatureSettings.copy(unsignedEncryption = true))
            },
            onDismiss = { confirmUnsignedEncryption = false },
        )
    }

    NekoKEMAppShell(
        state = NekoKEMUiState(
            nativeConnected = nativeConnected,
            nativeVersion = nativeVersion,
            privateKeyExists = keyState.privateKeyExists,
            fingerprint = keyState.fingerprint,
            selectedFileName = selectedInputName,
            publicKeyTemporary = temporaryPublicKey != null,
            publicKeyFileName = temporaryPublicKey?.displayName
                ?: if (selectedContactIds.isNotEmpty()) selectedContact?.displayName
                    ?: context.getString(R.string.not_available)
                else context.getString(R.string.default_public_key_filename),
            publicKeyFingerprint = if (selectedContactIds.isNotEmpty()) selectedContact?.fingerprint
                else temporaryPublicKey?.fingerprint ?: keyState.fingerprint,
            privateKeyTemporary = temporaryPrivateKey != null,
            privateKeyFileName = temporaryPrivateKey?.displayName
                ?: context.getString(R.string.default_private_key_filename),
            privateKeyFingerprint = temporaryPrivateKey?.fingerprint
                ?: keyState.fingerprint,
            running = running,
            contactsState = contactsState,
            publicKeyContactId = selectedContactId,
            publicKeyNote = selectedContact?.note,
            publicKeyRecipients = selectedContacts,
            publicKeyRecipientCount = selectedContactIds.size,
            contactSelection = contactSelection,
            uiStyle = uiStyle,
            themeColors = themeColors,
            canSign = keyState.canSign,
            signatureSettings = signatureSettings,
            secureScreen = secureScreen,
            autoUpdateCheck = updateSettings.autoCheck,
            updateChecking = updateChecking,
            decryptFolderSet = decryptFolder != null,
            decryptFolderName = decryptFolderName,
        ),
        actions = NekoKEMActions(
            onGenerate = {
                scope.launch {
                    val existing = try {
                        pageWork { keyManager.hasKeyFiles() }
                    } catch (_: Exception) {
                        true
                    }
                    replaceKeypair = false
                    if (existing) {
                        confirmKeypairReplacement = true
                    } else {
                        showGeneratePasswordDialog = true
                    }
                }
            },
            onCheckPassword = {
                passwordPrompt = PasswordPrompt.CHECK_PRIVATE_KEY
            },
            onExportPublicKey = {
                pendingOutputAction = PendingOutputAction.EXPORT_PUBLIC_KEY
                createOutputLauncher.launch(publicKeyExportRequest())
            },
            onExportPrivateKey = {
                pendingOutputAction = PendingOutputAction.EXPORT_PRIVATE_KEY
                createOutputLauncher.launch(encryptedPrivateKeyExportRequest())
            },
            onImportPublicKey = {
                pendingKeyImport = PendingKeyImport.PUBLIC_KEY
                importKeyLauncher.launch(arrayOf(ANY_MIME_TYPE))
            },
            onImportPrivateKey = {
                pendingKeyImport = PendingKeyImport.PRIVATE_KEY
                importKeyLauncher.launch(arrayOf(ANY_MIME_TYPE))
            },
            onDeletePublicKey = {
                pendingDelete = DeleteTarget.PUBLIC_KEY
            },
            onDeletePrivateKey = {
                pendingDelete = DeleteTarget.PRIVATE_KEY
            },
            onDeleteKeypair = {
                pendingDelete = DeleteTarget.KEYPAIR
            },
            onSelectFile = {
                selectFileLauncher.launch(arrayOf(ANY_MIME_TYPE))
            },
            onClearSelectedFile = { clearFileSelection() },
            onSelectTemporaryPublicKey = {
                selectTemporaryPublicKeyLauncher.launch(
                    arrayOf(ANY_MIME_TYPE),
                )
            },
            onRestoreDefaultPublicKey = {
                val abandoned = temporaryPublicKey
                temporaryPublicKey = null
                selectedContactIds = emptyList()
                transitionInputSelection(
                    InputSelectionEvent.KEY_SELECTION_CHANGED,
                )
                scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(abandoned) } }
                showSnackbar(R.string.snackbar_default_public_key_restored)
            },
            onSelectTemporaryPrivateKey = {
                selectTemporaryPrivateKeyLauncher.launch(
                    arrayOf(ANY_MIME_TYPE),
                )
            },
            onRestoreDefaultPrivateKey = {
                val abandoned = temporaryPrivateKey
                temporaryPrivateKey = null
                transitionInputSelection(
                    InputSelectionEvent.KEY_SELECTION_CHANGED,
                )
                scope.launch { pageWork { fileWorkflow.discardTemporaryPrivateKey(abandoned) } }
                showSnackbar(R.string.snackbar_default_private_key_restored)
            },
            onEncrypt = {
                val source = selectedDocument
                when {
                    source == null -> reportFailureReason(
                        R.string.operation_encrypt_file,
                        R.string.error_select_file_first,
                    )
                    // Signing needs this device's identity key pair.
                    !signatureSettings.unsignedEncryption && (!keyState.privateKeyExists || !keyState.canSign) -> reportFailure(
                        R.string.operation_encrypt_file,
                        LocalKeyManager.RESULT_SIGNING_KEY_LEGACY,
                    )
                    else -> {
                        // Contacts the user chose on the contacts page start ticked; nothing else does.
                        cancelRecipientPick()
                        // The dialog lists no archived contact, so none may start ticked where it cannot be seen.
                        val preset = selectedContactIds.filter { id -> contactsState.contacts.any { it.id == id && !it.archived } }
                        selectedContactIds = emptyList()
                        recipientPick = RecipientPick(contactIds = preset)
                    }
                }
            },
            onReencrypt = {
                when {
                    selectedDocument == null -> reportFailureReason(
                        R.string.operation_reencrypt_file,
                        R.string.error_select_file_first,
                    )
                    // Re-encryption opens the file with this device's own key only.
                    temporaryPrivateKey != null -> reportFailureReason(
                        R.string.operation_reencrypt_file,
                        R.string.error_reencrypt_own_key_only,
                    )
                    !keyState.privateKeyExists -> reportFailureReason(
                        R.string.operation_reencrypt_file,
                        R.string.error_private_key_not_found,
                    )
                    !signatureSettings.unsignedEncryption && !keyState.canSign -> reportFailure(
                        R.string.operation_reencrypt_file,
                        LocalKeyManager.RESULT_SIGNING_KEY_LEGACY,
                    )
                    else -> {
                        cancelRecipientPick()
                        val preset = selectedContactIds.filter { id -> contactsState.contacts.any { it.id == id && !it.archived } }
                        selectedContactIds = emptyList()
                        recipientPick = RecipientPick(contactIds = preset, reencrypt = true)
                    }
                }
            },
            onDecrypt = {
                when {
                    selectedDocument == null -> reportFailureReason(
                        R.string.operation_decrypt_file,
                        R.string.error_select_file_first,
                    )
                    temporaryPrivateKey == null &&
                        !keyState.privateKeyExists -> reportFailureReason(
                        R.string.operation_decrypt_file,
                        R.string.error_private_key_not_found,
                    )
                    else -> passwordPrompt = PasswordPrompt.DECRYPT_FILE
                }
            },
            onImportContact = { importContactLauncher.launch(arrayOf(ANY_MIME_TYPE)) },
            onChooseContact = { showContactPicker = true },
            onSelectContact = { contact, onSelected ->
                confirmVerified(listOf(contact)) {
                    selectContact(contact)
                    onSelected()
                }
            },
            onEditContact = { contactToEdit = it },
            onDeleteContact = { contactToDelete = it },
            onShowFingerprintQr = { showFingerprintQr = true },
            onScanContact = { contactToScan = it },
            onToggleContactSelection = { contact ->
                contactSelection = when {
                    contact.id in contactSelection -> contactSelection - contact.id
                    contactSelection.size < NativeBridge.MAX_RECIPIENTS -> contactSelection + contact.id
                    else -> contactSelection
                }
            },
            onClearContactSelection = { contactSelection = emptyList() },
            onEncryptForSelectedContacts = { onSelected ->
                // Only contacts still listed are applied; the choice stays explicit.
                val chosen = contactSelection.mapNotNull { id -> contactsState.contacts.firstOrNull { it.id == id } }
                if (chosen.isNotEmpty()) {
                    confirmVerified(chosen) {
                        val ids = chosen.map { it.id }
                        val previous = temporaryPublicKey
                        temporaryPublicKey = null
                        selectedContactIds = ids
                        transitionInputSelection(InputSelectionEvent.KEY_SELECTION_CHANGED)
                        scope.launch { pageWork { fileWorkflow.discardTemporaryPublicKey(previous) } }
                        showSnackbar(if (ids.size > 1) R.string.contact_recipients_selected else R.string.contact_selected)
                        onSelected()
                    }
                }
            },
            onSetContactPinned = { contact, pinned ->
                runContactOperation(
                    R.string.operation_update_contact,
                    if (pinned) R.string.contact_pinned_done else R.string.contact_unpinned_done,
                ) { publicKeyContacts.setPinned(contact.id, pinned).code }
            },
            onSetContactArchived = { contact, archived ->
                // An archived contact is hidden from the list, so it leaves the selection.
                if (archived) {
                    contactSelection = contactSelection - contact.id
                    selectedContactIds = selectedContactIds - contact.id
                }
                runContactOperation(
                    R.string.operation_update_contact,
                    if (archived) R.string.contact_archived_done else R.string.contact_unarchived_done,
                ) { publicKeyContacts.setArchived(contact.id, archived).code }
            },
            onSetContactVerified = { contact, verified ->
                runContactOperation(
                    R.string.operation_verify_contact,
                    if (verified) R.string.contact_verified else R.string.contact_unverified,
                ) { publicKeyContacts.setVerified(contact.id, contact.fingerprint, verified).code }
            },
            onUiStyleChange = onUiStyleChange,
            onThemeColorsChange = onThemeColorsChange,
            onUpgradeKey = { passwordPrompt = PasswordPrompt.UPGRADE_KEY },
            onChangePassword = { showChangePasswordDialog = true },
            onExportLegacyPublicKey = {
                pendingOutputAction = PendingOutputAction.EXPORT_LEGACY_PUBLIC_KEY
                createOutputLauncher.launch(legacyPublicKeyExportRequest())
            },
            onExportLegacyPrivateKey = {
                passwordPrompt = PasswordPrompt.EXPORT_LEGACY_PRIVATE_KEY
            },
            onUnsignedEncryptionChange = { enabled ->
                // Turning signing off always asks first; turning it back on never does.
                if (enabled) {
                    confirmUnsignedEncryption = true
                } else {
                    updateSignatureSettings(signatureSettings.copy(unsignedEncryption = false))
                }
            },
            onRecordOriginalNameChange = { record ->
                updateSignatureSettings(signatureSettings.copy(recordOriginalName = record))
            },
            onRequireSignatureChange = { required ->
                updateSignatureSettings(signatureSettings.copy(requireSignature = required))
            },
            onSecureScreenChange = ::updateSecureScreen,
            onDecryptFolderChange = { enabled ->
                // Turning it on picks the folder first; cancelling the picker leaves it off.
                if (enabled) chooseDecryptFolderLauncher.launch(null) else storeDecryptFolder(null)
            },
            onChooseDecryptFolder = { chooseDecryptFolderLauncher.launch(decryptFolder) },
            onCheckUpdate = { checkForUpdate(manual = true) },
            onAutoUpdateChange = { enabled ->
                if (!storeUpdateSettings(UpdateSettingsStore.read(context).copy(autoCheck = enabled))) {
                    showSnackbar(R.string.error_settings_save)
                }
            },
        ),
        snackbarHostState = snackbarHostState,
    )
}

private fun combineProgress(
    first: OperationProgressSnapshot?,
    second: OperationProgressSnapshot,
): OperationProgressSnapshot {
    if (first == null) {
        return second
    }
    return OperationProgressSnapshot(
        processedBytes = first.processedBytes + second.processedBytes,
        totalBytes = first.totalBytes + second.totalBytes,
        elapsedMillis = first.elapsedMillis + second.elapsedMillis,
    )
}

private fun resultReason(
    context: Context,
    @StringRes operationResource: Int,
    code: Int,
): String {
    val reasonResource = when (code) {
        LocalKeyManager.RESULT_STORAGE_ERROR -> when (operationResource) {
            R.string.operation_delete_public_key,
            R.string.operation_delete_private_key,
            R.string.operation_delete_contact,
            R.string.operation_delete_keypair -> R.string.error_reason_delete
            else -> R.string.error_reason_storage
        }
        LocalKeyManager.RESULT_DELETED_RESIDUE_RETAINED -> R.string.error_reason_delete_residue
        LocalKeyManager.RESULT_FINGERPRINT_MISMATCH ->
            R.string.error_reason_fingerprint_mismatch
        LocalKeyManager.RESULT_KEY_PAIR_MISMATCH -> R.string.error_reason_key_pair_mismatch
        LocalKeyManager.RESULT_KEY_PAIR_PASSWORD_FAILED -> R.string.error_reason_authentication
        LocalKeyManager.RESULT_PUBLIC_KEY_COPY_FAILED ->
            R.string.error_reason_public_key_copy
        LocalKeyManager.RESULT_PUBLIC_KEY_PARSE_FAILED ->
            R.string.error_reason_public_key_parse
        LocalKeyManager.RESULT_PUBLIC_KEY_NORMALIZE_FAILED ->
            R.string.error_reason_public_key_normalize
        LocalKeyManager.RESULT_PUBLIC_KEY_PERMISSION_FAILED ->
            R.string.error_reason_public_key_permission
        LocalKeyManager.RESULT_PUBLIC_KEY_COMMIT_FAILED ->
            R.string.error_reason_public_key_commit
        LocalKeyManager.RESULT_PUBLIC_KEY_INTEGRITY_FAILED ->
            R.string.error_reason_public_key_integrity
        LocalKeyManager.RESULT_SIGNING_KEY_LEGACY -> R.string.error_reason_signing_key
        LocalKeyManager.RESULT_ALREADY_IDENTITY -> R.string.error_reason_already_identity
        LocalKeyManager.RESULT_SIGNATURE_INVALID -> R.string.error_reason_signature_invalid
        LocalKeyManager.RESULT_SIGNATURE_REQUIRED -> R.string.error_reason_signature_required
        LocalKeyManager.RESULT_SIGNER_NOT_TRUSTED -> R.string.error_reason_signer_not_trusted
        LocalKeyManager.RESULT_LEGACY_PRIVATE_KEY -> R.string.error_reason_legacy_private_key
        LocalKeyManager.RESULT_LEGACY_IMPORT_UNCONFIRMED -> R.string.error_reason_legacy_import_changed
        LocalKeyManager.RESULT_IMPORTED_NOT_UPGRADED -> R.string.error_reason_imported_not_upgraded
        NativeBridge.RESULT_INVALID_ARGUMENT -> R.string.error_reason_invalid_argument
        NativeBridge.RESULT_ALLOCATION_ERROR -> R.string.error_reason_memory
        NativeBridge.RESULT_JAVA_EXCEPTION -> R.string.error_reason_jni
        else -> when (operationResource) {
            R.string.operation_generate_keypair ->
                R.string.error_reason_key_generation
            R.string.operation_check_password,
            R.string.operation_import_private_key ->
                R.string.error_reason_authentication
            R.string.operation_encrypt_file -> R.string.error_reason_encrypt
            R.string.operation_reencrypt_file -> R.string.error_reason_reencrypt
            R.string.operation_decrypt_file -> R.string.error_reason_decrypt
            R.string.operation_import_public_key ->
                R.string.error_reason_public_key
            R.string.operation_select_temporary_public_key,
            R.string.operation_save_contact,
            R.string.operation_select_contact ->
                R.string.error_reason_public_key
            R.string.operation_select_temporary_private_key ->
                R.string.error_reason_authentication
            R.string.operation_upgrade_key -> R.string.error_reason_upgrade
            R.string.operation_change_password -> R.string.error_reason_authentication
            R.string.operation_export_public_key,
            R.string.operation_export_legacy_public_key,
            R.string.operation_export_private_key -> R.string.error_reason_export
            R.string.operation_export_legacy_private_key -> R.string.error_reason_authentication
            R.string.operation_delete_public_key,
            R.string.operation_delete_private_key,
            R.string.operation_delete_contact,
            R.string.operation_delete_keypair -> R.string.error_reason_delete
            else -> R.string.error_reason_core
        }
    }
    return context.getString(reasonResource)
}

/** Core's signature report as completion lines; an unsigned file is marked red. */
private fun signatureDetails(
    context: Context,
    signature: SignatureReport?,
    signerLabel: String?,
): List<OperationResultDetail> {
    if (signature == null) return emptyList()
    val format = OperationResultDetail(
        R.string.completion_format,
        context.getString(R.string.completion_format_value, signature.format),
    )
    val status = when (signature.status) {
        NativeBridge.SIGNATURE_TRUSTED -> OperationResultDetail(
            R.string.completion_signature,
            when {
                signature.signedBySelf -> context.getString(R.string.signature_trusted_self)
                signerLabel != null -> context.getString(R.string.signature_trusted_contact, signerLabel)
                // Trusted but not by this device's key: never claim it was.
                else -> context.getString(R.string.signature_trusted_contact_unnamed)
            },
        )
        NativeBridge.SIGNATURE_VALID_UNTRUSTED -> OperationResultDetail(
            R.string.completion_signature,
            context.getString(R.string.signature_untrusted),
            warning = true,
        )
        else -> OperationResultDetail(
            R.string.completion_signature,
            context.getString(R.string.signature_none),
            warning = true,
        )
    }
    val signer = signature.signerFingerprint?.let {
        OperationResultDetail(R.string.completion_signer_fingerprint, it)
    }
    return listOfNotNull(format, status, signer)
}

private const val ANY_MIME_TYPE = "*/*"
// How long the warning before keeping a NekoKEM 4.x private key stays up
// before it can be confirmed; the desktop apps wait as long.
private const val LEGACY_KEEP_WAIT_SECONDS = 3

/** This App's versionName, such as "5.0.0". */
private fun installedVersion(context: Context): String = try {
    context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
} catch (_: android.content.pm.PackageManager.NameNotFoundException) {
    ""
}
