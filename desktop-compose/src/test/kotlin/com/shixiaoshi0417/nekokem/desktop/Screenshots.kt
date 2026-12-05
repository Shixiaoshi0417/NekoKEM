package com.shixiaoshi0417.nekokem.desktop

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.InternalComposeUiApi
import androidx.compose.ui.LocalSystemTheme
import androidx.compose.ui.SystemTheme
import androidx.compose.ui.unit.Density
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.jetbrains.skia.EncodedImageFormat

/**
 * Renders the real window offscreen, with the real bridge and Core, into PNG
 * files: `./gradlew screenshots -Pnekokem.bridge=… -Pnekokem.shots=…`. The
 * keys and contacts are made in a temporary directory first.
 */
@OptIn(InternalComposeUiApi::class)
// Everything runs on the Swing thread, where the scene also posts its own work.
fun main(args: Array<String>): Unit = runBlocking(Dispatchers.Main) {
    val out = File(args.getOrElse(0) { "build/screenshots" }).apply { mkdirs() }
    val work = kotlin.io.path.createTempDirectory("nekokem-shots").toFile()
    fun file(name: String) = File(work, name).absolutePath
    val password = "correct horse battery staple"
    for (name in listOf("me", "alice", "bob")) {
        withContext(Dispatchers.IO) { Backend.run(OperationRequest(id = "keygen-$name", kind = Kind.Keygen, publicPath = file("$name.public.key"), privatePath = file("$name.private.key.enc"), password = password, confirmation = password)) { _, _ -> } }
    }
    withContext(Dispatchers.IO) {
        runCatching { Backend.saveContact(file("alice.public.key"), "", false, "Alice") }.getOrNull()?.let { Backend.setVerified(it.id, it.fingerprint, true) }
        runCatching { Backend.saveContact(file("bob.public.key"), "", false, "Bob · laptop") }.getOrNull()?.let { Backend.setPinned(it.id, true) }
    }
    File(work, "report.pdf").writeBytes(ByteArray(3_000_000) { it.toByte() })

    for (style in Style.entries) for (theme in listOf(SystemTheme.Light, SystemTheme.Dark)) {
        // The save dialog answers with a new file beside the input, as a user would.
        val saved = mutableListOf<String>()
        val outFolder = File(work, "${style.wire}-${theme.name}-out").apply { mkdirs() }
        val chooser = object : FileChooser {
            override suspend fun open() = null
            override suspend fun save(suggested: String, directory: String?) = File(directory ?: work.path, "${style.wire}-${theme.name}-$suggested").absolutePath.also(saved::add)
            override suspend fun folder(directory: String?) = outFolder.absolutePath
        }
        val state = AppState(this, chooser) {}
        state.start()
        while (!state.loaded || !state.contactsLoaded) delay(20)
        state.changeStyle(style)
        val scene = ImageComposeScene(1180 * 2, 820 * 2, Density(2f)) {
            CompositionLocalProvider(LocalSystemTheme provides theme) { NekoKEMApp(state) }
        }
        suspend fun shot(name: String) {
            var time = 0L
            repeat(40) { Snapshot.sendApplyNotifications(); scene.render(time); time += 50_000_000L; delay(5) }
            val image = scene.render(time)
            File(out, "${style.wire}-${theme.name.lowercase()}-$name.png").writeBytes(image.encodeToData(EncodedImageFormat.PNG)!!.bytes)
        }
        suspend fun settle() { repeat(100) { delay(20); if (!state.busy && !state.contactBusy) return } }

        suspend fun done() { repeat(200) { delay(20); if (!state.locked && state.fileAction == null) return } }
        state.switchTab(View.Files); settle()
        shot("files-empty")
        state.setPath(PathField.OwnPublicKey, file("me.public.key"))
        state.setPath(PathField.SignKeyPath, file("me.private.key.enc"))
        state.setPath(PathField.Input, file("report.pdf"))
        shot("files")
        state.encrypt(); settle()
        state.contacts.first { it.note == "Alice" }.let(state::toggleContact)
        shot("encrypt-recipients")
        state.confirmRecipients()
        check(state.askingPassword) { "Signing asks for the password" }
        shot("encrypt-password")
        state.password.edit { append(password) }
        state.confirmPassword(); done()
        check(state.result?.output == saved.last() && File(saved.last()).length() > 3_000_000) { "Encrypted file was not saved: ${state.failure}" }
        shot("encrypt-done")

        // The file comes back through the same page: pick it, decrypt, save.
        val encrypted = saved.last()
        state.setPath(PathField.Input, encrypted)
        state.setPath(PathField.OtherPrivateKey, file("alice.private.key.enc"))
        state.decrypt()
        state.password.edit { append(password) }
        state.confirmPassword(); done()
        check(state.result?.signature != null && File(saved.last()).readBytes().contentEquals(File(work, "report.pdf").readBytes())) { "Decrypted file differs: ${state.failure}" }
        shot("decrypt-done")
        state.restoreDefaultKey()

        // With a decrypt folder set, files go there without the save dialog and
        // a taken name gets a number.
        val dialogs = saved.size
        state.changeDecryptFolder(true)
        while (state.choosing != null) delay(20)
        check(state.decryptFolder == outFolder.absolutePath) { "Decrypt folder was not set" }
        repeat(2) {
            state.setPath(PathField.Input, encrypted)
            state.setPath(PathField.OtherPrivateKey, file("alice.private.key.enc"))
            state.decrypt()
            state.password.edit { append(password) }
            state.confirmPassword(); done()
        }
        val restored = File(work, "report.pdf").readBytes()
        check(saved.size == dialogs) { "The save dialog was shown although a folder is set" }
        check(File(outFolder, "report.pdf").readBytes().contentEquals(restored) && File(outFolder, "report (1).pdf").readBytes().contentEquals(restored)) {
            "Decrypt folder output is wrong: ${outFolder.list()?.toList()} ${state.failure}"
        }
        check(state.result?.output == File(outFolder, "report (1).pdf").absolutePath) { "Result names ${state.result?.output}" }
        shot("decrypt-folder-done")
        state.restoreDefaultKey()

        state.switchTab(View.Keygen); settle()
        shot("keygen")
        // The user's own private key, exported for NekoKEM 5.2 with the same password.
        state.changeKeyMode(KeyMode.Export)
        state.changeExportPrivate(true)
        check(state.privatePath == file("me.private.key.enc")) { "Export did not start from the user's own private key" }
        state.setPath(PathField.Output, file("${style.wire}-${theme.name}-private-5.2.nkpr"))
        shot("keys-export-private")
        state.password.edit { append(password) }
        state.submit(); settle()
        check(state.successMessage == "legacyPrivateExported" && File(file("${style.wire}-${theme.name}-private-5.2.nkpr")).length() > 0) { "Private key was not exported: ${state.failure}" }
        shot("keys-export-private-done")
        // A new password for the user's own key pair, then the old one again for the next style.
        state.changeKeyMode(KeyMode.Password)
        check(state.privatePath == file("me.private.key.enc")) { "Password change did not start from the user's own private key" }
        state.setPath(PathField.PublicPath, file("me.public.key"))
        state.password.edit { append(password) }
        state.newPassword.edit { append("a new password") }
        state.confirmation.edit { append("a new password") }
        shot("keys-change-password")
        state.submit(); settle()
        check(state.successMessage == "passwordChanged") { "Password was not changed: ${state.failure}" }
        shot("keys-change-password-done")
        state.password.edit { append("a new password") }
        state.newPassword.edit { append(password) }
        state.confirmation.edit { append(password) }
        state.submit(); settle()
        check(state.successMessage == "passwordChanged") { "Password was not changed back: ${state.failure}" }
        state.changeKeyMode(KeyMode.Generate)

        state.switchTab(View.Contacts); settle()
        shot("contacts")

        state.switchTab(View.Fingerprint); settle()
        state.setPath(PathField.KeyPath, file("alice.public.key"))
        state.submit(); settle()
        shot("fingerprint")
        state.result?.fingerprint?.let(state::showQr)
        shot("fingerprint-qr")
        state.closeQr()

        state.switchTab(View.Settings); settle()
        shot("settings-decrypt-folder")
        // Cleared again, so the next style starts with the save dialog.
        state.changeDecryptFolder(false)
        shot("settings")

        // A newer release with its notes, folded and then opened.
        state.announce(UpdateStatus.Available("5.3.0", demoNotes))
        shot("update")
        state.toggleNotes()
        shot("update-notes")
        state.dismissUpdate()
        scene.close()
    }
    work.deleteRecursively()
    println("Screenshots: ${out.absolutePath}")
    Unit
}

private val demoNotes = listOf(
    NoteLine("heading", "What's new"),
    NoteLine("text", "This release adds release notes to the update prompt."),
    NoteLine("item", "Release notes: folded until opened, then they scroll inside a box of limited height."),
    NoteLine("item", "Check for updates: the notes come in the App's language, Chinese or English."),
    NoteLine("heading", "Compatibility and upgrading"),
    NoteLine("item", "Files and keys are unchanged; NekoKEM 5.2 opens everything this release writes."),
    NoteLine("item", "Download the new version from the release page and verify it before installing."),
    NoteLine("heading", "Platform and validation boundaries"),
    NoteLine("item", "Windows 10/11 x64: CLI, GUI and MSI installer, without Authenticode signatures."),
    NoteLine("item", "Linux GUI: built on Ubuntu 24.04, needs glibc 2.39 or later."),
    NoteLine("item", "macOS Apple Silicon arm64: GUI minimum macOS 13, ad-hoc signed."),
)
