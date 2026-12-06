package com.shixiaoshi0417.nekokem.ui

import android.app.Activity
import android.os.Build
import androidx.activity.BackEventCompat
import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.foundation.clickable
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.IconButton
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.activity.compose.BackHandler
import androidx.annotation.StringRes
import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.selection.selectable
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.platform.LocalContext
import androidx.compose.runtime.saveable.rememberSaveable
import com.shixiaoshi0417.nekokem.i18n.AppLanguages
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.Icon
import androidx.compose.material3.ShortNavigationBar
import androidx.compose.material3.ShortNavigationBarItem
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.shixiaoshi0417.nekokem.R
import com.shixiaoshi0417.nekokem.ui.theme.ThemeColor
import com.shixiaoshi0417.nekokem.ui.theme.ThemeColorSettings
import com.shixiaoshi0417.nekokem.ui.theme.ThemeColors
import com.shixiaoshi0417.nekokem.keys.PublicKeyContact
import com.shixiaoshi0417.nekokem.keys.PublicKeyContactsState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

data class NekoKEMUiState(
    val nativeConnected: Boolean,
    val nativeVersion: String?,
    val privateKeyExists: Boolean,
    val fingerprint: String?,
    val selectedFileName: String?,
    val publicKeyTemporary: Boolean,
    val publicKeyFileName: String,
    val publicKeyFingerprint: String?,
    val privateKeyTemporary: Boolean,
    val privateKeyFileName: String,
    val privateKeyFingerprint: String?,
    val running: Boolean,
    val contactsState: PublicKeyContactsState = PublicKeyContactsState(),
    val publicKeyContactId: String? = null,
    val publicKeyNote: String? = null,
    // Saved-contact recipients still listed, in order, and how many were chosen.
    val publicKeyRecipients: List<PublicKeyContact> = emptyList(),
    val publicKeyRecipientCount: Int = 0,
    // Checkbox selection on the contacts page, not yet applied to encryption.
    val contactSelection: List<String> = emptyList(),
    val uiStyle: UiStyle = UiStyles.default,
    val themeColors: ThemeColorSettings = ThemeColorSettings(),
    /** This device's key is an identity key: files are signed with it. */
    val canSign: Boolean = false,
    val signatureSettings: SignatureSettings = SignatureSettings(),
    /** The whole app is kept out of screenshots and the recent-apps preview. */
    val secureScreen: Boolean = true,
    val autoUpdateCheck: Boolean = true,
    val updateChecking: Boolean = false,
    /** Decrypted files go to a set folder instead of the save dialog. */
    val decryptFolderSet: Boolean = false,
    /** The set folder's name, or null when it cannot be reached any more. */
    val decryptFolderName: String? = null,
)

data class NekoKEMActions(
    val onGenerate: () -> Unit,
    val onCheckPassword: () -> Unit,
    val onExportPublicKey: () -> Unit,
    val onExportPrivateKey: () -> Unit,
    val onImportPublicKey: () -> Unit,
    val onImportPrivateKey: () -> Unit,
    val onDeletePublicKey: () -> Unit,
    val onDeletePrivateKey: () -> Unit,
    val onDeleteKeypair: () -> Unit,
    val onSelectFile: () -> Unit,
    val onClearSelectedFile: () -> Unit,
    val onSelectTemporaryPublicKey: () -> Unit,
    val onRestoreDefaultPublicKey: () -> Unit,
    val onSelectTemporaryPrivateKey: () -> Unit,
    val onRestoreDefaultPrivateKey: () -> Unit,
    val onEncrypt: () -> Unit,
    val onDecrypt: () -> Unit,
    /** Opens the selected encrypted file and encrypts it again for other keys. */
    val onReencrypt: () -> Unit = {},
    val onImportContact: () -> Unit,
    val onChooseContact: () -> Unit,
    /** Uses one saved contact; [onSelected] runs once it is chosen, after any unverified-key warning. */
    val onSelectContact: (contact: PublicKeyContact, onSelected: () -> Unit) -> Unit,
    val onEditContact: (PublicKeyContact) -> Unit,
    val onDeleteContact: (PublicKeyContact) -> Unit,
    val onToggleContactSelection: (PublicKeyContact) -> Unit = {},
    val onClearContactSelection: () -> Unit = {},
    val onEncryptForSelectedContacts: (onSelected: () -> Unit) -> Unit = {},
    val onSetContactVerified: (PublicKeyContact, Boolean) -> Unit = { _, _ -> },
    val onSetContactPinned: (PublicKeyContact, Boolean) -> Unit = { _, _ -> },
    val onSetContactArchived: (PublicKeyContact, Boolean) -> Unit = { _, _ -> },
    val onUiStyleChange: (UiStyle) -> Unit = {},
    val onThemeColorsChange: (ThemeColorSettings) -> Unit = {},
    val onUpgradeKey: () -> Unit = {},
    val onChangePassword: () -> Unit = {},
    val onExportLegacyPublicKey: () -> Unit = {},
    /** Asks for the password, then where to save the NKPR v2 copy. */
    val onExportLegacyPrivateKey: () -> Unit = {},
    /** Turning unsigned encryption on goes through the red warning first. */
    val onUnsignedEncryptionChange: (Boolean) -> Unit = {},
    val onRequireSignatureChange: (Boolean) -> Unit = {},
    val onRecordOriginalNameChange: (Boolean) -> Unit = {},
    val onSecureScreenChange: (Boolean) -> Unit = {},
    /** Turning it on picks the folder first. */
    val onDecryptFolderChange: (Boolean) -> Unit = {},
    val onChooseDecryptFolder: () -> Unit = {},
    val onCheckUpdate: () -> Unit = {},
    val onAutoUpdateChange: (Boolean) -> Unit = {},
    val onShowFingerprintQr: () -> Unit = {},
    val onScanContact: (PublicKeyContact) -> Unit = {},
)

internal enum class AppDestination(
    @StringRes val titleResource: Int,
    @StringRes val tabResource: Int,
) {
    FILES(R.string.navigation_files, R.string.tab_files),
    KEYS(R.string.navigation_keys, R.string.tab_keys),
    CONTACTS(R.string.navigation_contacts, R.string.tab_contacts),
    SETTINGS(R.string.navigation_settings, R.string.tab_settings),
    ABOUT(R.string.navigation_about, R.string.tab_about),
}

/** The bottom bar's tabs; About is reached from Settings. */
internal val BarDestinations = AppDestination.entries - AppDestination.ABOUT

/** The tab that stays highlighted while a page reached from it is open. */
internal val AppDestination.barTab: AppDestination
    get() = if (this == AppDestination.ABOUT) AppDestination.SETTINGS else this

private val AppDestination.selectedIcon: ImageVector
    get() = when (this) {
        AppDestination.FILES -> Icons.Filled.Home
        AppDestination.KEYS -> Icons.Filled.Lock
        AppDestination.CONTACTS -> Icons.Filled.Person
        AppDestination.SETTINGS -> Icons.Filled.Settings
        AppDestination.ABOUT -> Icons.Filled.Info
    }

// Solid icons in both states, so the bar shows as much white as possible; the
// pill indicator marks the selected tab.
private val AppDestination.unselectedIcon: ImageVector
    get() = selectedIcon

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun NekoKEMAppShell(
    state: NekoKEMUiState,
    actions: NekoKEMActions,
    snackbarHostState: SnackbarHostState,
) {
    if (state.uiStyle == UiStyle.MIUIX) {
        MiuixAppShell(state, actions, snackbarHostState)
        return
    }
    val scope = rememberCoroutineScope()
    var destination by rememberSaveable { mutableStateOf(AppDestination.FILES) }
    var animateNavigation by remember { mutableStateOf(true) }
    val motion = MaterialTheme.motionScheme
    val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
    // Predictive back: a secondary page follows the system back gesture and
    // reveals Files beneath it. Files itself leaves back to the system, which
    // shows its back-to-home animation.
    val backProgress = remember { Animatable(0f) }
    var backEdge by remember { mutableIntStateOf(BackEventCompat.EDGE_LEFT) }
    val previewingFiles by remember { derivedStateOf { backProgress.value > 0f } }
    // About goes back to Settings, where it is opened from.
    PredictiveBackHandler(
        enabled = destination != AppDestination.FILES && destination != AppDestination.ABOUT && !state.running,
    ) { events ->
        try {
            events.collect { event ->
                backEdge = event.swipeEdge
                backProgress.snapTo(event.progress)
            }
            // The gesture already showed Files; arrive without a second transition.
            animateNavigation = false
            destination = AppDestination.FILES
            backProgress.snapTo(0f)
        } catch (error: CancellationException) {
            // A cancelled gesture returns the page to its resting position.
            scope.launch { backProgress.animateTo(0f) }
            throw error
        }
    }

    BackHandler(enabled = destination == AppDestination.ABOUT && !state.running) {
        animateNavigation = true
        destination = AppDestination.SETTINGS
    }

    BoxWithConstraints(Modifier.fillMaxSize()) {
        val layout = WindowLayout.forWidth(maxWidth)
        // Tablets: tabs move to a rail on the left, and the title lines up with
        // the page's centered column.
        val railWidth = if (layout.rail) 80.dp else 0.dp
        // Contacts in two panes start at the left, like their list.
        val titleInset = if (layout.twoPane && destination == AppDestination.CONTACTS) {
            0.dp
        } else {
            ((maxWidth - railWidth - ContentMaxWidth) / 2).coerceAtLeast(0.dp)
        }
        val selectTab = { item: AppDestination ->
            if (destination.barTab != item) {
                animateNavigation = true
                destination = item
            }
        }
        CompositionLocalProvider(LocalWindowLayout provides layout) {
            Scaffold(
                topBar = {
                    TopAppBar(
                        modifier = Modifier.padding(start = railWidth),
                        expandedHeight = (64f * fontScale).dp,
                        navigationIcon = {
                            if (destination == AppDestination.ABOUT) {
                                IconButton(onClick = {
                                    animateNavigation = true
                                    destination = AppDestination.SETTINGS
                                }) {
                                    Icon(
                                        Icons.AutoMirrored.Filled.ArrowBack,
                                        contentDescription = stringResource(R.string.tab_settings),
                                    )
                                }
                            }
                        },
                        title = {
                            Text(
                                text = stringResource(destination.titleResource),
                                style = MaterialTheme.typography.titleLargeEmphasized,
                                modifier = Modifier.padding(start = titleInset),
                            )
                        },
                    )
                },
                // Material 3 Expressive short navigation bar, as in LunexSU: the
                // selected tab's icon fills and sits in a pill indicator.
                bottomBar = {
                    if (!layout.rail) ShortNavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
                        BarDestinations.forEach { item ->
                            val selected = destination.barTab == item
                            ShortNavigationBarItem(
                                selected = selected,
                                enabled = !state.running,
                                onClick = { selectTab(item) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = null,
                                    )
                                },
                                label = {
                                    Text(
                                        stringResource(item.tabResource),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                },
                            )
                        }
                    }
                },
                snackbarHost = { SnackbarHost(snackbarHostState) },
            ) { padding ->
                Row(Modifier.fillMaxSize()) {
                    if (layout.rail) {
                        NavigationRail(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                            modifier = Modifier.width(railWidth),
                        ) {
                            Spacer(Modifier.weight(1f))
                            BarDestinations.forEach { item ->
                                val selected = destination.barTab == item
                                NavigationRailItem(
                                    selected = selected,
                                    enabled = !state.running,
                                    onClick = { selectTab(item) },
                                    icon = { Icon(item.selectedIcon, contentDescription = null) },
                                    label = { Text(stringResource(item.tabResource), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                )
                            }
                            Spacer(Modifier.weight(1f))
                        }
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .padding(padding),
                    ) {
                        if (previewingFiles && destination != AppDestination.FILES) {
                            // Visual preview only; the page being left keeps the semantics.
                            Box(modifier = Modifier.fillMaxSize().clearAndSetSemantics {}) {
                                FileOperationsPage(state, actions)
                            }
                        }
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .graphicsLayer {
                                    // Material predictive back: shrink to 90%, shift away from the
                                    // swipe edge and round the corners as the finger moves.
                                    val progress = backProgress.value
                                    val scale = 1f - 0.1f * progress
                                    scaleX = scale
                                    scaleY = scale
                                    val direction = if (backEdge == BackEventCompat.EDGE_RIGHT) -1f else 1f
                                    translationX = direction * progress *
                                        (size.width / 20f - 8.dp.toPx()).coerceAtLeast(0f)
                                    shape = RoundedCornerShape(28.dp * progress)
                                    clip = progress > 0f
                                    shadowElevation = 6.dp.toPx() * progress
                                }
                                .background(MaterialTheme.colorScheme.background),
                        ) {
                            // A newly opened page fades in with the expressive motion scheme. The
                            // page being left goes at once, so its semantics never linger.
                            key(destination) {
                                val pageAlpha = remember { Animatable(if (animateNavigation) 0f else 1f) }
                                LaunchedEffect(Unit) { pageAlpha.animateTo(1f, motion.defaultEffectsSpec()) }
                                Box(modifier = Modifier.fillMaxSize().graphicsLayer { alpha = pageAlpha.value }) {
                                    when (destination) {
                                        AppDestination.FILES -> FileOperationsPage(state, actions)
                                        AppDestination.KEYS -> KeyManagementPage(state, actions)
                                        AppDestination.CONTACTS -> PublicKeyContactsPage(
                                            state,
                                            actions,
                                            onUse = { contact ->
                                                actions.onSelectContact(contact) {
                                                    animateNavigation = true
                                                    destination = AppDestination.FILES
                                                }
                                            },
                                            onEncryptSelected = {
                                                actions.onEncryptForSelectedContacts {
                                                    animateNavigation = true
                                                    destination = AppDestination.FILES
                                                }
                                            },
                                        )
                                        AppDestination.SETTINGS -> SettingsPage(state, actions) {
                                            animateNavigation = true
                                            destination = AppDestination.ABOUT
                                        }
                                        AppDestination.ABOUT -> AboutPage(state, actions)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FileOperationsPage(
    state: NekoKEMUiState,
    actions: NekoKEMActions,
) {
    val selectedName = state.selectedFileName
        ?: stringResource(R.string.selected_file_none)
    val canRun = state.nativeConnected && !state.running

    PageColumn {
        HeroCard {
            Text(
                text = stringResource(R.string.selected_file_label),
                style = MaterialTheme.typography.labelLarge,
            )
            Text(
                modifier = Modifier.padding(top = 8.dp),
                text = selectedName,
                style = MaterialTheme.typography.titleLargeEmphasized,
            )
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(top = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ExpressiveButton(
                    text = stringResource(R.string.action_select_file),
                    onClick = actions.onSelectFile,
                    enabled = !state.running,
                )
                if (state.selectedFileName != null) {
                    ExpressiveButton(
                        text = stringResource(R.string.action_clear_selection),
                        onClick = actions.onClearSelectedFile,
                        enabled = !state.running,
                        emphasis = ActionEmphasis.TEXT,
                    )
                }
            }
        }
        ActionButtonGroup(
            modifier = Modifier.padding(top = 16.dp),
            size = ActionSize.MEDIUM,
            actions = listOf(
                GroupAction(
                    text = stringResource(R.string.action_encrypt),
                    enabled = canRun && state.selectedFileName != null,
                    onClick = actions.onEncrypt,
                ),
                GroupAction(
                    text = stringResource(R.string.action_decrypt),
                    enabled = canRun && state.selectedFileName != null,
                    onClick = actions.onDecrypt,
                ),
            ),
        )
        ExpressiveButton(
            text = stringResource(R.string.action_reencrypt),
            onClick = actions.onReencrypt,
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            enabled = canRun && state.selectedFileName != null,
            emphasis = ActionEmphasis.TONAL,
            size = ActionSize.MEDIUM,
        )
        if (state.signatureSettings.unsignedEncryption) {
            UnsignedWarningText(modifier = Modifier.padding(top = 12.dp))
        }
        Spacer(modifier = Modifier.height(24.dp))
        // Public keys are chosen in the dialog that Encrypt opens.
        KeySelectionCard(
            titleResource = R.string.decryption_private_key_title,
            temporary = state.privateKeyTemporary,
            fileName = state.privateKeyFileName,
            fingerprint = state.privateKeyFingerprint,
        ) {
            CardAction(
                labelResource = R.string.action_select_other_private_key,
                enabled = canRun,
                onClick = actions.onSelectTemporaryPrivateKey,
            )
            if (state.privateKeyTemporary) {
                CardAction(
                    labelResource = R.string.action_restore_default_private_key,
                    enabled = !state.running,
                    onClick = actions.onRestoreDefaultPrivateKey,
                    emphasis = ActionEmphasis.OUTLINED,
                )
            }
        }
    }
}

@Composable
private fun KeySelectionCard(
    @StringRes titleResource: Int,
    temporary: Boolean,
    fileName: String,
    fingerprint: String?,
    @StringRes sourceResource: Int? = null,
    note: String? = null,
    actions: @Composable ColumnScope.() -> Unit,
) {
    val unavailable = stringResource(R.string.not_available)
    SectionCard {
        Text(
            text = stringResource(titleResource),
            style = MaterialTheme.typography.titleMediumEmphasized,
        )
        Text(
            modifier = Modifier.padding(top = 4.dp),
            text = stringResource(
                R.string.key_source_line,
                stringResource(
                    sourceResource ?: if (temporary) {
                        R.string.key_source_temporary_saf
                    } else {
                        R.string.key_source_app_default
                    },
                ),
            ),
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            text = stringResource(R.string.key_file_line, fileName),
            style = MaterialTheme.typography.bodyMedium,
        )
        if (!note.isNullOrBlank()) {
            Text(
                text = stringResource(R.string.contact_note_line, note),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        Text(
            text = stringResource(
                R.string.key_fingerprint_line,
                fingerprint ?: unavailable,
            ),
            style = MaterialTheme.typography.bodySmall,
        )
        actions()
    }
}

@Composable
private fun KeyManagementPage(
    state: NekoKEMUiState,
    actions: NekoKEMActions,
) {
    val unavailable = stringResource(R.string.not_available)
    val canRun = state.nativeConnected && !state.running

    PageColumn {
        HeroCard(highlighted = state.privateKeyExists) {
            Text(
                text = stringResource(
                    if (state.privateKeyExists) {
                        R.string.private_key_exists
                    } else {
                        R.string.private_key_not_found
                    },
                ),
                style = MaterialTheme.typography.titleLargeEmphasized,
            )
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 16.dp),
                color = LocalContentColor.current.copy(alpha = 0.24f),
            )
            Text(
                text = stringResource(R.string.fingerprint_label),
                style = MaterialTheme.typography.labelLarge,
            )
            Text(
                modifier = Modifier.padding(top = 8.dp),
                text = state.fingerprint ?: unavailable,
                style = MaterialTheme.typography.bodyMedium,
            )
            if (state.fingerprint != null && !state.canSign) {
                Text(
                    modifier = Modifier.padding(top = 12.dp),
                    text = stringResource(R.string.key_legacy_status),
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
        if (state.fingerprint != null) {
            ActionButton(
                labelResource = R.string.action_show_fingerprint_qr,
                enabled = !state.running,
                onClick = actions.onShowFingerprintQr,
                emphasis = ActionEmphasis.TONAL,
            )
        }
        ActionButton(
            labelResource = R.string.action_generate_keypair,
            enabled = canRun,
            onClick = actions.onGenerate,
            size = ActionSize.MEDIUM,
        )
        ActionButtonGroup(
            modifier = Modifier.padding(vertical = 4.dp),
            emphasis = ActionEmphasis.TONAL,
            actions = listOf(
                GroupAction(
                    text = stringResource(R.string.action_check_password),
                    enabled = canRun && state.privateKeyExists,
                    onClick = actions.onCheckPassword,
                ),
                GroupAction(
                    text = stringResource(R.string.action_change_password),
                    enabled = canRun && state.privateKeyExists && state.canSign,
                    onClick = actions.onChangePassword,
                ),
            ),
        )
        if (state.fingerprint != null && state.privateKeyExists && !state.canSign) {
            ActionButton(
                labelResource = R.string.action_upgrade_key,
                enabled = canRun,
                onClick = actions.onUpgradeKey,
            )
        }
        if (state.canSign) {
            ActionButton(
                labelResource = R.string.action_export_legacy_public_key,
                enabled = canRun,
                onClick = actions.onExportLegacyPublicKey,
                emphasis = ActionEmphasis.TONAL,
            )
        }
        Spacer(modifier = Modifier.height(12.dp))
        ActionButtonGroup(
            modifier = Modifier.padding(vertical = 4.dp),
            emphasis = ActionEmphasis.TONAL,
            actions = listOf(
                GroupAction(
                    text = stringResource(R.string.action_import_public_key),
                    enabled = canRun,
                    onClick = actions.onImportPublicKey,
                ),
                GroupAction(
                    text = stringResource(R.string.action_export_public_key),
                    enabled = canRun && state.fingerprint != null,
                    onClick = actions.onExportPublicKey,
                ),
            ),
        )
        ActionButtonGroup(
            modifier = Modifier.padding(vertical = 4.dp),
            emphasis = ActionEmphasis.TONAL,
            actions = listOf(
                GroupAction(
                    text = stringResource(R.string.action_import_private_key),
                    enabled = canRun,
                    onClick = actions.onImportPrivateKey,
                ),
                GroupAction(
                    text = stringResource(R.string.action_export_private_key),
                    enabled = canRun && state.privateKeyExists,
                    onClick = actions.onExportPrivateKey,
                ),
            ),
        )
        if (state.privateKeyExists) {
            ActionButton(
                labelResource = R.string.action_export_legacy_private_key,
                enabled = canRun,
                onClick = actions.onExportLegacyPrivateKey,
                emphasis = ActionEmphasis.TONAL,
            )
        }
        Spacer(modifier = Modifier.height(12.dp))
        ActionButtonGroup(
            modifier = Modifier.padding(vertical = 4.dp),
            emphasis = ActionEmphasis.DESTRUCTIVE,
            actions = listOf(
                GroupAction(
                    text = stringResource(R.string.action_delete_public_key),
                    enabled = canRun && state.fingerprint != null,
                    onClick = actions.onDeletePublicKey,
                ),
                GroupAction(
                    text = stringResource(R.string.action_delete_private_key),
                    enabled = canRun && state.privateKeyExists,
                    onClick = actions.onDeletePrivateKey,
                ),
            ),
        )
        ActionButton(
            labelResource = R.string.action_delete_keypair,
            enabled = canRun && (state.fingerprint != null || state.privateKeyExists),
            onClick = actions.onDeleteKeypair,
            emphasis = ActionEmphasis.DESTRUCTIVE,
        )
    }
}

@Composable
private fun SettingsPage(state: NekoKEMUiState, actions: NekoKEMActions, onOpenAbout: () -> Unit) {
    val running = state.running
    val uiStyle = state.uiStyle
    val onUiStyleChange = actions.onUiStyleChange
    val context = LocalContext.current
    var showLanguages by remember { mutableStateOf(false) }
    var showUiStyles by remember { mutableStateOf(false) }
    var showThemeColors by remember { mutableStateOf(false) }
    if (showThemeColors) {
        AlertDialog(
            onDismissRequest = { showThemeColors = false },
            title = { Text(stringResource(R.string.settings_theme_color_title)) },
            text = {
                val colors = state.themeColors
                @Composable
                fun Option(selected: Boolean, swatch: Color, label: String, onClick: () -> Unit) {
                    Row(
                        modifier = Modifier.fillMaxWidth().selectable(
                            selected = selected,
                            role = Role.RadioButton,
                            onClick = {
                                showThemeColors = false
                                onClick()
                            },
                        ).padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = selected, onClick = null)
                        // The color itself, beside its name.
                        Box(Modifier.padding(start = 12.dp).size(20.dp).background(swatch, CircleShape))
                        Text(label, modifier = Modifier.padding(start = 12.dp).weight(1f))
                    }
                }
                Column(Modifier.selectableGroup()) {
                    if (Build.VERSION.SDK_INT >= 31) {
                        // The swatch is the wallpaper color the switch would apply.
                        Option(
                            selected = colors.dynamic,
                            swatch = dynamicLightColorScheme(context).primary,
                            label = stringResource(R.string.settings_dynamic_color_title),
                            onClick = { actions.onThemeColorsChange(colors.copy(dynamic = true)) },
                        )
                    }
                    ThemeColor.entries.forEach { color ->
                        Option(
                            selected = !(colors.dynamic && ThemeColors.dynamicSupported) && colors.color == color,
                            swatch = color.seed,
                            label = stringResource(color.labelResource),
                            onClick = { actions.onThemeColorsChange(ThemeColorSettings(color, dynamic = false)) },
                        )
                    }
                }
            },
            confirmButton = {
                DialogButton(stringResource(R.string.action_close), onClick = { showThemeColors = false })
            },
        )
    }
    if (showUiStyles) {
        AlertDialog(
            onDismissRequest = { showUiStyles = false },
            title = { Text(stringResource(R.string.settings_ui_style_title)) },
            text = {
                Column(Modifier.selectableGroup()) {
                    UiStyle.entries.forEach { style ->
                        Row(
                            modifier = Modifier.fillMaxWidth().selectable(
                                selected = uiStyle == style,
                                role = Role.RadioButton,
                                onClick = {
                                    showUiStyles = false
                                    onUiStyleChange(style)
                                },
                            ).padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = uiStyle == style, onClick = null)
                            Text(
                                stringResource(style.labelResource),
                                modifier = Modifier.padding(start = 12.dp).weight(1f),
                            )
                        }
                    }
                }
            },
            confirmButton = {
                DialogButton(stringResource(R.string.action_close), onClick = { showUiStyles = false })
            },
        )
    }
    var languageSaveFailed by remember { mutableStateOf(false) }
    val selection = AppLanguages.selection(context)
    if (languageSaveFailed) {
        AlertDialog(
            onDismissRequest = { languageSaveFailed = false },
            title = { Text(stringResource(R.string.error_dialog_title)) },
            text = { Text(stringResource(R.string.error_language_save)) },
            confirmButton = {
                DialogButton(stringResource(R.string.action_close), onClick = { languageSaveFailed = false })
            },
        )
    }
    if (showLanguages) {
        AlertDialog(
            onDismissRequest = { showLanguages = false },
            title = { Text(stringResource(R.string.settings_language_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()).selectableGroup()) {
                    AppLanguages.tags.forEachIndexed { index, tag ->
                        Row(
                            modifier = Modifier.fillMaxWidth().selectable(
                                selected = selection == tag,
                                role = Role.RadioButton,
                                onClick = {
                                    showLanguages = false
                                    if (AppLanguages.setSelection(context, tag)) {
                                        if (Build.VERSION.SDK_INT < 33) (context as Activity).recreate()
                                    } else languageSaveFailed = true
                                },
                            ).padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = selection == tag, onClick = null)
                            Text(
                                if (tag.isEmpty()) stringResource(R.string.settings_language_system)
                                else AppLanguages.names(context)[index],
                                modifier = Modifier.padding(start = 12.dp).weight(1f),
                            )
                        }
                    }
                }
            },
            confirmButton = {
                DialogButton(stringResource(R.string.action_close), onClick = { showLanguages = false })
            },
        )
    }
    PageColumn {
        Text(
            text = stringResource(R.string.settings_appearance_title),
            style = MaterialTheme.typography.titleLargeEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 16.dp)) {
            SettingRow(
                titleResource = R.string.settings_theme_title,
                valueResource = R.string.settings_theme_system,
            )
            ChoiceSetting(
                title = stringResource(R.string.settings_ui_style_title),
                running = running,
                value = stringResource(uiStyle.labelResource),
                onClick = { showUiStyles = true },
            )
            ChoiceSetting(
                title = stringResource(R.string.settings_language_title),
                running = running,
                value = if (selection.isEmpty()) {
                    stringResource(R.string.settings_language_system)
                } else {
                    AppLanguages.names(context)[AppLanguages.tags.indexOf(selection)]
                },
                onClick = { showLanguages = true },
            )
            // Dynamic color is both a switch and the first choice in the color list.
            val colors = state.themeColors
            if (ThemeColors.dynamicSupported) {
                SwitchSetting(
                    title = stringResource(R.string.settings_dynamic_color_title),
                    checked = colors.dynamic,
                    running = running,
                    onCheckedChange = { actions.onThemeColorsChange(colors.copy(dynamic = it)) },
                )
            }
            ChoiceSetting(
                title = stringResource(R.string.settings_theme_color_title),
                running = running,
                value = if (colors.dynamic && ThemeColors.dynamicSupported) {
                    stringResource(R.string.settings_dynamic_color_title)
                } else {
                    stringResource(colors.color.labelResource)
                },
                onClick = { showThemeColors = true },
            )
            SettingRow(
                titleResource = R.string.settings_version_title,
                valueResource = R.string.app_version,
            )
        }
        Text(
            modifier = Modifier.padding(top = 24.dp),
            text = stringResource(R.string.settings_signing_title),
            style = MaterialTheme.typography.titleLargeEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 16.dp)) {
            val unsigned = state.signatureSettings.unsignedEncryption
            SwitchSetting(
                title = stringResource(R.string.settings_unsigned_title),
                checked = unsigned,
                running = running,
                onCheckedChange = actions.onUnsignedEncryptionChange,
                warning = unsigned,
            )
            if (unsigned) UnsignedWarningText(modifier = Modifier.padding(horizontal = 8.dp))
            // Unsigned files never record a name, so the switch waits for signing.
            SwitchSetting(
                title = stringResource(R.string.settings_record_name_title),
                checked = state.signatureSettings.recordOriginalName,
                running = running || unsigned,
                onCheckedChange = actions.onRecordOriginalNameChange,
            )
            SwitchSetting(
                title = stringResource(R.string.settings_require_signature_title),
                checked = state.signatureSettings.requireSignature,
                running = running,
                onCheckedChange = actions.onRequireSignatureChange,
            )
        }
        Text(
            modifier = Modifier.padding(top = 24.dp),
            text = stringResource(R.string.settings_privacy_title),
            style = MaterialTheme.typography.titleLargeEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 16.dp)) {
            SwitchSetting(
                title = stringResource(R.string.settings_secure_screen_title),
                checked = state.secureScreen,
                running = running,
                onCheckedChange = actions.onSecureScreenChange,
            )
        }
        Text(
            modifier = Modifier.padding(top = 24.dp),
            text = stringResource(R.string.settings_decrypt_title),
            style = MaterialTheme.typography.titleLargeEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 16.dp)) {
            SwitchSetting(
                title = stringResource(R.string.settings_decrypt_folder_title),
                checked = state.decryptFolderSet,
                running = running,
                onCheckedChange = actions.onDecryptFolderChange,
            )
            if (state.decryptFolderSet) {
                ChoiceSetting(
                    title = stringResource(R.string.settings_decrypt_folder_location),
                    running = running,
                    value = state.decryptFolderName
                        ?: stringResource(R.string.settings_decrypt_folder_unavailable),
                    onClick = actions.onChooseDecryptFolder,
                )
            }
        }
        Text(
            modifier = Modifier.padding(top = 24.dp),
            text = stringResource(R.string.settings_updates_title),
            style = MaterialTheme.typography.titleLargeEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 16.dp)) {
            SwitchSetting(
                title = stringResource(R.string.settings_auto_update_title),
                checked = state.autoUpdateCheck,
                running = false,
                onCheckedChange = actions.onAutoUpdateChange,
            )
        }
        SectionCard(modifier = Modifier.padding(top = 24.dp)) {
            Row(
                Modifier.fillMaxWidth().clickable(enabled = !state.running, onClick = onOpenAbout)
                    .padding(horizontal = 20.dp, vertical = 18.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    stringResource(R.string.tab_about),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
            }
        }
    }
}

/** A switch row; the whole row toggles it. [warning] tints the title red. */
@Composable
private fun SwitchSetting(
    title: String,
    checked: Boolean,
    running: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    warning: Boolean = false,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(
                value = checked,
                enabled = !running,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(horizontal = 8.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(end = 16.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.titleMedium,
                color = if (warning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
        }
        Switch(checked = checked, onCheckedChange = null, enabled = !running)
    }
}

/** Opens a picker; its corners morph while pressed like the other buttons. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ChoiceSetting(title: String, running: Boolean, value: String, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        shapes = ButtonDefaults.shapes(),
        enabled = !running,
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
    ) {
        Column(Modifier.fillMaxWidth()) {
            Text(
                title,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun AboutPage(state: NekoKEMUiState, actions: NekoKEMActions) {
    val unavailable = stringResource(R.string.not_available)

    PageColumn {
        // The App icon framed by an Expressive shape; decorative, so it has no description.
        // The icon stays near its 192 px bitmap size so it is not upscaled.
        val cookie = MaterialShapes.Cookie9Sided.toShape()
        Box(
            modifier = Modifier
                .size(96.dp)
                .background(MaterialTheme.colorScheme.primaryContainer, cookie),
            contentAlignment = Alignment.Center,
        ) {
            Image(
                painter = painterResource(R.mipmap.ic_launcher),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier.size(78.dp).clip(cookie),
            )
        }
        Text(
            modifier = Modifier.padding(top = 20.dp),
            text = stringResource(R.string.app_version),
            style = MaterialTheme.typography.headlineMediumEmphasized,
        )
        SectionCard(modifier = Modifier.padding(top = 24.dp)) {
            Text(
                text = stringResource(
                    if (state.nativeConnected) {
                        R.string.native_core_connected
                    } else {
                        R.string.native_core_unavailable
                    },
                ),
            )
            Text(
                text = stringResource(
                    R.string.openssl_version,
                    state.nativeVersion ?: unavailable,
                ),
            )
        }
        ExpressiveButton(
            text = stringResource(
                if (state.updateChecking) R.string.update_checking else R.string.action_check_update,
            ),
            onClick = actions.onCheckUpdate,
            modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
            enabled = !state.updateChecking,
            emphasis = ActionEmphasis.TONAL,
        )
    }
}

@Composable
private fun PageColumn(content: @Composable ColumnScope.() -> Unit) {
    // On tablets the page keeps to a centered column instead of stretching.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .wrapContentWidth(Alignment.CenterHorizontally)
            .widthIn(max = ContentMaxWidth)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.Top,
        horizontalAlignment = Alignment.Start,
        content = content,
    )
}

/** The page's leading card, in the primary container color when [highlighted]. */
@Composable
private fun HeroCard(
    highlighted: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = if (highlighted) {
            CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            )
        } else {
            CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHighest,
            )
        },
    ) {
        Column(modifier = Modifier.padding(24.dp), content = content)
    }
}

@Composable
private fun SectionCard(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        ),
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            content = content,
        )
    }
}

@Composable
private fun SettingRow(
    @StringRes titleResource: Int,
    @StringRes valueResource: Int,
) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp),
    ) {
        Text(
            modifier = Modifier.fillMaxWidth(),
            text = stringResource(titleResource),
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            modifier = Modifier.padding(top = 4.dp),
            text = stringResource(valueResource),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ActionButton(
    @StringRes labelResource: Int,
    enabled: Boolean,
    onClick: () -> Unit,
    emphasis: ActionEmphasis = ActionEmphasis.FILLED,
    size: ActionSize = ActionSize.SMALL,
) {
    ExpressiveButton(
        text = stringResource(labelResource),
        onClick = onClick,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        enabled = enabled,
        emphasis = emphasis,
        size = size,
    )
}

/** A key card's own action, spanning the card. */
@Composable
private fun CardAction(
    @StringRes labelResource: Int,
    enabled: Boolean,
    onClick: () -> Unit,
    emphasis: ActionEmphasis = ActionEmphasis.TONAL,
) {
    ExpressiveButton(
        text = stringResource(labelResource),
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        enabled = enabled,
        emphasis = emphasis,
    )
}
