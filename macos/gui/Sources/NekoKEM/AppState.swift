#if os(macOS)
import AppKit
#else
import UIKit
#endif
import Foundation

enum Destination: String, CaseIterable, Identifiable {
    case files, keys, contacts, settings
    var id: String { rawValue }
    var key: String { switch self { case .files: return "navFiles"; case .keys: return "navKeys"; case .contacts: return "navContacts"; case .settings: return "settings" } }
    var symbol: String { switch self { case .files: return "doc.fill"; case .keys: return "key.fill"; case .contacts: return "person.2.fill"; case .settings: return "gearshape.fill" } }
}
enum Screen: String { case keygen, files, fingerprint, contacts, settings }
// The key page generates identity keys, upgrades a 4.x key pair or exports the
// two-component public key that NekoKEM 4.x and earlier read.
enum KeyMode: Int { case generate, password, upgrade, export }
enum PathField: String { case input, output, keyPath, publicPath, privatePath, contactKeyPath, signKeyPath, ownPublicKey, otherPrivateKey }
enum Feedback { case form, list }

/// A finished encryption or decryption whose staged output waits for the place to save it.
struct Unsaved {
    var outcome: Outcome
    var kind: Kind
    var source: String
    var contacts: [Contact]
    var own: Bool
    var others: [String]
}

struct UpgradePrompt {
    var keyPath: String
    var keyText: String?
    var note: String
    var contact: String
    var fingerprint: String
    var fromSigner: Bool
}

/// The window's state and actions, step for step the same as the Compose
/// desktop app (desktop-compose AppState.kt), so the desktop apps behave alike.
/// The file page works as on Android: choose a file, press Encrypt or Decrypt,
/// answer what is asked, and choose where to save once the work is done.
@MainActor
final class AppState: ObservableObject {
    @Published private(set) var screen = Screen.files
    @Published private(set) var language = "en"
    @Published private(set) var selectedLanguage = "system"
    @Published private(set) var version = "6.1.0"
    @Published private(set) var loaded = false
    @Published private(set) var busy = false
    @Published private(set) var cancelling = false
    private var cancelPending = false
    private var jobId = ""
    @Published private(set) var result: Outcome?
    @Published private(set) var successMessage = "success"
    @Published private(set) var failure: String?
    @Published private(set) var feedback = Feedback.form
    @Published private(set) var progress: (processed: UInt64, total: UInt64)?

    // Another file starts again: the last result belonged to the previous one.
    @Published var input = "" { didSet { if input != oldValue { discardStaged(); resetFeedback() }; edited("input") } }
    @Published var output = "" { didSet { if output != oldValue { withdrawOverwrite() }; edited("output") } }
    @Published var keyPath = "" { didSet { edited("keyPath") } }
    @Published var publicPath = "" { didSet { if publicPath != oldValue { withdrawReplace() }; edited("publicPath") } }
    @Published var privatePath = "" {
        didSet {
            if privatePath != oldValue {
                withdrawReplace(); withdrawLegacy()
                // The older-format warning belonged to the previous key.
                if failure == "legacy-unconfirmed" { failure = nil }
            }
            edited("privatePath")
        }
    }
    @Published var password = "" { didSet { edited("password") } }
    @Published var confirmation = "" { didSet { edited("confirmation") } }
    // Change password: the new password; `password` holds the current one.
    @Published var newPassword = "" { didSet { edited("newPassword") } }
    // Ticked to hand the password to the login keychain once the operation accepts it.
    @Published var saveToKeychain = false
    // What the keychain last answered: saved, not saved, or nothing saved for this key.
    @Published private(set) var keychainNotice: String?
    @Published var keyText = "" { didSet { edited("keyText") } }
    @Published private(set) var pasteKey = false
    // Saved-contact recipients, in selection order: shared by the Contacts page and the recipient sheet.
    @Published private(set) var selected: [String] = []
    @Published var replace = false
    @Published var overwrite = false
    @Published var contactKeyPath = "" { didSet { edited("contactKeyPath") } }
    @Published var contactKeyText = "" { didSet { edited("contactKeyText") } }
    @Published private(set) var contactPaste = false
    @Published var note = "" { didSet { edited("note") } }

    // Unsigned output is never saved: every launch signs again.
    @Published private(set) var unsigned = false
    @Published private(set) var requireSignature = false
    // Signed files record the input's name; off keeps them readable by NekoKEM 5.1.
    @Published private(set) var recordName = true
    // Decrypted files go straight to this folder when set; empty asks every time.
    @Published private(set) var decryptFolder = ""
    // The folder could not be written last time, so the save panel asked instead.
    @Published private(set) var decryptFolderFailed = false
    // The user's own key pair. The private key is the only default: it signs and
    // decrypts. The public key is offered first when choosing recipients, never ticked.
    @Published var signKeyPath = "" { didSet { edited("signKeyPath") } }
    @Published private(set) var ownPublicKey = ""
    // Decryption uses the user's own private key unless another is chosen for now.
    @Published private(set) var otherPrivateKey = ""
    var decryptKey: String { otherPrivateKey.isEmpty ? signKeyPath : otherPrivateKey }
    // Encrypt or Decrypt was pressed and its questions are being answered, or it runs.
    @Published private(set) var fileAction: Kind?
    @Published private(set) var askingPassword = false
    // The output is written to a private staged file first. It stays there, and
    // can be saved again, when the chosen place could not be written.
    private var staged: Unsaved?
    @Published private(set) var unsaved = false
    // Pressing Encrypt asks for the recipients.
    @Published var choosingRecipients = false
    @Published private(set) var ownSelected = false
    // Public key files added in the sheet for this file alone; ticked when added.
    @Published private(set) var otherKeys: [String] = []
    // Unverified contacts are encrypted to only after a second, warned press.
    @Published private(set) var unverifiedWarned = false
    @Published private(set) var keyMode = KeyMode.generate
    // Export mode: the private key for NekoKEM 5.2 instead of the public key for 4.x.
    @Published private(set) var exportPrivate = false
    // Turning off signing needs an explicit, red-marked confirmation.
    @Published var confirmingUnsigned = false

    private var update = UpdatePreferences()
    private var stored = DesktopPreferences()
    @Published private(set) var autoUpdate = true
    @Published private(set) var checkingUpdate = false
    @Published private(set) var updateNotice: String?
    @Published var availableVersion = ""
    @Published var availableNotes: [NoteLine] = []
    // The release notes start folded each time a release is announced.
    @Published var notesOpen = false
    @Published var qrFingerprint = ""
    #if os(iOS)
    /// The contact pages opened on top of the contact list.
    @Published var contactPath: [ContactRoute] = []
    /// The key task open under the Keys tab.
    @Published var keysPath: [KeyRoute] = []
    #endif
    @Published private(set) var signerSaved = false
    // Replacing keys is offered only after Core reported existing keys at the
    // chosen paths, must be ticked for each run and is withdrawn when they change.
    @Published private(set) var replaceOffered = false
    @Published private(set) var overwriteOffered = false
    // Upgrading an older-format private key that is not the user's saved own
    // key: the bridge warns first, and the box can be ticked only after the
    // warning was up for legacyConfirmSeconds (the bridge checks that too).
    // Withdrawn when the private key path, the mode or the page changes.
    @Published private(set) var legacyOffered = false
    @Published var legacyConfirmed = false
    @Published private(set) var legacyWait = 0
    private var legacyTimer: Task<Void, Never>?
    // Same as the bridge's LEGACY_CONFIRM_DELAY.
    static let legacyConfirmSeconds = 3
    @Published private(set) var invalidField: String?
    @Published private(set) var choosing = false
    @Published var contacts: [Contact] = []
    @Published private(set) var unreadable = 0
    @Published private(set) var contactsFailure: String?
    @Published private(set) var contactsLoaded = false
    @Published private(set) var contactBusy = false
    @Published private(set) var editing: String?
    @Published var noteDraft = "" { didSet { edited("noteDraft") } }
    @Published private(set) var confirmingDelete: String?
    @Published private(set) var highlighted: String?
    @Published private(set) var recipients: [Contact] = []
    @Published private(set) var ownRecipient = false
    @Published private(set) var otherRecipients: [String] = []
    // The saved contact that made the last encryption fail, named beside the error.
    @Published private(set) var failedContact: Contact?
    @Published private(set) var upgradePrompt: UpgradePrompt?
    @Published var upgradeChecked = false
    private var closeRequested = false
    /// Screenshots show fixed data and never touch the user's files.
    var demo = false

    var locked: Bool { busy || contactBusy || choosing }
    var editable: Bool { !locked && loaded }
    func t(_ key: String) -> String { Strings.get(key, language) }
    func label(_ contact: Contact) -> String { !contact.note.isEmpty ? contact.note : (!contact.name.isEmpty ? contact.name : t("pastedKey")) }

    var destination: Destination {
        switch screen {
        case .files: return .files
        case .keygen, .fingerprint: return .keys
        case .contacts: return .contacts
        case .settings: return .settings
        }
    }
    var kind: Kind {
        switch screen {
        case .keygen:
            switch keyMode {
            case .generate: return .keygen
            case .password: return .changePassword
            case .upgrade: return .upgrade
            case .export: return exportPrivate ? .exportLegacyPrivate : .exportLegacy
            }
        default: return .fingerprint
        }
    }
    var signing: Bool { fileAction == .encrypt && !unsigned }
    var passwordRequired: Bool { screen == .keygen && (keyMode != .export || exportPrivate) }
    /// The private key whose password the visible password field asks for.
    var keychainKeyPath: String {
        if screen == .keygen { return privatePath }
        return fileAction == .encrypt || fileAction == .reencrypt ? signKeyPath : decryptKey
    }
    /// A new key has no saved password to fill in.
    var keychainFillOffered: Bool { askingPassword || (screen == .keygen && (keyMode == .upgrade || keyMode == .password || (keyMode == .export && exportPrivate))) }

    /// Reads the saved password into the field, after Touch ID or the login password.
    func fillFromKeychain() {
        let path = keychainKeyPath
        if locked || path.isEmpty { return }
        keychainNotice = nil
        if demo { return }
        Task {
            guard await PrivateKeyKeychain.authenticate(t("keychainReason")) else { return }
            // The question may have been closed, or moved to another key, meanwhile.
            guard !locked, keychainFillOffered, keychainKeyPath == path else { return }
            switch PrivateKeyKeychain.read(path) {
            case .password(let saved): password = saved
            case .missing: keychainNotice = "keychainMissing"
            case .failed: keychainNotice = "keychainFailed"
            }
        }
    }
    private func rememberPassword(_ path: String, _ value: String) {
        keychainNotice = PrivateKeyKeychain.save(path, value) ? "keychainSaved" : "keychainNotSaved"
    }
    var percent: Int? {
        guard let progress, progress.total > 0 else { return nil }
        return min(100, Int(progress.processed * 100 / progress.total))
    }
    var selectedContacts: [Contact] { selected.compactMap { id in contacts.first { $0.id == id } } }
    var recipientCount: Int { selected.count + otherKeys.count + (ownSelected ? 1 : 0) }
    var unverifiedChosen: [Contact] { selectedContacts.filter { !$0.verified } }
    var atRecipientLimit: Bool { recipientCount >= maxRecipients }
    var signerContact: Contact? { contacts.first { $0.id == result?.signature?.contact } }
    var upgradeName: String { contacts.first { $0.id == upgradePrompt?.contact }.map(label) ?? t("savedContact") }

    private static let contactFailures = ["contact-missing", "contact-invalid", "contact-mismatch", "contact-storage"]
    private static let day: Int64 = 24 * 60 * 60 * 1000

    /// Runs a blocking native call off the main thread.
    private func native<T>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(with: Result { try work() }) }
        }
    }
    private func code(_ error: Error) -> String {
        guard let failure = error as? BridgeFailure, Strings.has(failure.code) else { return "internal" }
        return failure.code
    }
    private var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    func start() {
        Task {
            do {
                let settings = try await native { try Backend.settings() }
                language = settings.language; selectedLanguage = settings.selection; version = settings.version
                if let saved = try? await native({ try Backend.desktopPreferences() }) {
                    stored = saved
                    requireSignature = saved.requireSignature; signKeyPath = saved.signKeyPath; ownPublicKey = saved.publicKeyPath
                    #if os(iOS)
                    // The app's container moves with each install; the keys moved with it.
                    signKeyPath = AppFiles.relocated(signKeyPath); ownPublicKey = AppFiles.relocated(ownPublicKey)
                    #endif
                    recordName = saved.recordName
                    decryptFolder = saved.decryptFolder
                }
                loaded = true
                if ProcessInfo.processInfo.environment["NEKOKEM_NATIVE_STARTUP_EVIDENCE"] == "1" {
                    print("NekoKEM native startup: settings-ready"); fflush(stdout)
                }
            } catch { failure = code(error); return }
            #if os(macOS)
            // iOS has no program to ask GitHub with; its settings link to the release page instead.
            if let saved = try? await native({ try Backend.updatePreferences() }) { update = saved; autoUpdate = saved.auto }
            if update.auto && (now - update.lastCheck >= Self.day || now < update.lastCheck) { checkForUpdate(manual: false) }
            #endif
            await refreshContacts()
        }
    }

    private func storePreferences() {
        guard !demo else { return }
        stored.requireSignature = requireSignature; stored.signKeyPath = signKeyPath; stored.publicKeyPath = ownPublicKey
        stored.recordName = recordName
        stored.decryptFolder = decryptFolder
        let value = stored
        Task { _ = try? await native { try Backend.save(value) } }
    }
    private func storeUpdate() {
        guard !demo else { return }
        let value = update
        Task { do { try await native { try Backend.save(value) } } catch { updateNotice = code(error) } }
    }

    func changeRequireSignature(_ value: Bool) { requireSignature = value; storePreferences() }
    func changeRecordName(_ value: Bool) { recordName = value; storePreferences() }
    /// Turning it on chooses the folder first; closing that panel leaves it off.
    func changeDecryptFolder(_ enabled: Bool) {
        if enabled { chooseDecryptFolder(); return }
        if locked { return }
        decryptFolder = ""; decryptFolderFailed = false; storePreferences()
    }
    func chooseDecryptFolder() {
        if locked || !loaded { return }
        #if os(macOS)
        choosing = true
        defer { choosing = false }
        let panel = NSOpenPanel()
        panel.canChooseFiles = false; panel.canChooseDirectories = true; panel.canCreateDirectories = true; panel.allowsMultipleSelection = false
        if !decryptFolder.isEmpty { panel.directoryURL = URL(fileURLWithPath: decryptFolder, isDirectory: true) }
        guard panel.runModal() == .OK, let path = panel.url?.path else { return }
        decryptFolder = path; decryptFolderFailed = false; storePreferences()
        #endif
    }
    func changeAutoUpdate(_ value: Bool) { autoUpdate = value; update.auto = value; storeUpdate() }
    func toggleUnsigned(_ value: Bool) {
        if !value { unsigned = false; confirmingUnsigned = false; return }
        // The switch stays off until the warning is confirmed.
        confirmingUnsigned = true
    }
    func confirmUnsigned(_ enable: Bool) { unsigned = enable; confirmingUnsigned = false }

    func checkForUpdate(manual: Bool) {
        if checkingUpdate || demo { return }
        checkingUpdate = true
        if manual { updateNotice = nil }
        Task {
            let status = (try? await native { Backend.checkUpdate() }) ?? .failed
            checkingUpdate = false
            if status != .failed { update.lastCheck = now; storeUpdate() }
            if case .available(let found, let notes) = status, manual || found != update.ignored { availableNotes = notes; notesOpen = false; availableVersion = found }
            else if manual { updateNotice = status == .current ? "upToDate" : "updateFailed" }
        }
    }
    func openRelease() {
        let target = availableVersion
        availableVersion = ""
        Task { do { try await native { try Backend.openReleasePage(target) } } catch { updateNotice = code(error) } }
    }
    func ignoreRelease() { update.ignored = availableVersion; availableVersion = ""; storeUpdate() }
    #if os(iOS)
    /// The latest release on GitHub, in the system's browser.
    func openLatestRelease() {
        if let url = URL(string: "https://github.com/Shixiaoshi0417/NekoKEM/releases/latest") { UIApplication.shared.open(url) }
    }
    #endif

    private func withdrawReplace() { replaceOffered = false; replace = false }
    private func withdrawLegacy() { legacyTimer?.cancel(); legacyTimer = nil; legacyOffered = false; legacyConfirmed = false; legacyWait = 0 }
    private func offerLegacy() {
        withdrawLegacy()
        legacyOffered = true; legacyWait = Self.legacyConfirmSeconds
        legacyTimer = Task { @MainActor [weak self] in
            for _ in 0..<AppState.legacyConfirmSeconds {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, !Task.isCancelled else { return }
                self.legacyWait -= 1
            }
        }
    }
    private func withdrawOverwrite() { overwriteOffered = false; overwrite = false }

    func path(_ field: PathField) -> String {
        switch field {
        case .input: return input
        case .output: return output
        case .keyPath: return keyPath
        case .publicPath: return publicPath
        case .privatePath: return privatePath
        case .contactKeyPath: return contactKeyPath
        case .signKeyPath: return signKeyPath
        case .ownPublicKey: return ownPublicKey
        case .otherPrivateKey: return otherPrivateKey
        }
    }
    func setPath(_ field: PathField, _ value: String) {
        switch field {
        case .input: input = value
        case .output: output = value
        case .keyPath: keyPath = value
        case .publicPath: publicPath = value
        case .privatePath: privatePath = value
        case .contactKeyPath: contactKeyPath = value
        case .signKeyPath: signKeyPath = value; if screen == .settings { storePreferences() }
        case .ownPublicKey: ownPublicKey = value; storePreferences()
        case .otherPrivateKey: otherPrivateKey = value
        }
    }
    /// Editing the field that an error points at clears the error.
    func edited(_ field: String) { if invalidField == field { invalidField = nil; failure = nil } }

    // Pasted contact text should be public, but is cleared like key text in
    // case a private key was pasted by mistake.
    func clearSecrets() { password = ""; confirmation = ""; newPassword = ""; keyText = ""; contactKeyText = ""; saveToKeychain = false }

    private func resetFeedback() {
        result = nil; failure = nil; invalidField = nil; progress = nil
        recipients = []; ownRecipient = false; otherRecipients = []; failedContact = nil; signerSaved = false
        upgradePrompt = nil; keychainNotice = nil
        feedback = .form; successMessage = "success"
    }

    func open(_ destination: Destination) {
        if destination == self.destination { return }
        switch destination {
        case .files: switchTo(.files)
        case .keys: switchTo(.keygen)
        case .contacts: switchTo(.contacts)
        case .settings: switchTo(.settings)
        }
    }
    func switchTo(_ value: Screen) {
        if locked || !loaded || value == screen { return }
        clearSecrets()
        output = ""
        resetFeedback()
        editing = nil; confirmingDelete = nil; highlighted = nil
        withdrawReplace(); withdrawOverwrite(); withdrawLegacy()
        confirmingUnsigned = false; closeRecipientsNow(); discardStaged()
        pasteKey = false
        screen = value
        #if os(iOS)
        fillSaveDefaults()
        #endif
        if value == .files || value == .contacts { Task { await refreshContacts() } }
    }
    func changeSource(paste: Bool) {
        if locked || !loaded || paste == pasteKey { return }
        keyText = ""; pasteKey = paste; resetFeedback()
    }
    func changeKeyMode(_ mode: KeyMode) {
        if locked || !loaded || mode == keyMode { return }
        password = ""; confirmation = ""; newPassword = ""
        output = ""
        keyMode = mode
        withdrawReplace(); withdrawOverwrite(); withdrawLegacy(); resetFeedback()
        if mode == .export && exportPrivate && privatePath.isEmpty { privatePath = signKeyPath }
        // A new password is for the user's own key pair unless they pick another.
        if mode == .password {
            #if os(iOS)
            publicPath = ownPublicKey; privatePath = signKeyPath
            #else
            if publicPath.isEmpty { publicPath = ownPublicKey }
            if privatePath.isEmpty { privatePath = signKeyPath }
            #endif
        }
        #if os(iOS)
        fillSaveDefaults()
        #endif
    }
    /// Export mode's choice; the private key starts as the user's own.
    func changeExportPrivate(_ value: Bool) {
        if locked || !loaded || value == exportPrivate { return }
        password = ""; output = ""
        exportPrivate = value
        if value && privatePath.isEmpty { privatePath = signKeyPath }
        withdrawOverwrite(); resetFeedback()
        #if os(iOS)
        fillSaveDefaults()
        #endif
    }
    func changeContactSource(paste: Bool) {
        if locked || !loaded || paste == contactPaste { return }
        contactKeyText = ""; contactPaste = paste; resetFeedback()
    }

    private func fileName(_ path: String) -> String { (path as NSString).lastPathComponent }
    /// The field names a file that the operation writes, rather than one it reads.
    func saves(_ field: PathField) -> Bool {
        // Upgrading changes existing key files, so it opens them.
        let opening = screen == .keygen && (keyMode == .upgrade || keyMode == .password || (keyMode == .export && field == .privatePath))
        return [.output, .publicPath, .privatePath].contains(field) && !opening
    }
    private func saveName(_ field: PathField) -> String {
        switch field {
        case .publicPath: return "public.key"
        case .privatePath: return "private.key.enc"
        default: return exportPrivate ? "private-5.2.nkpr" : "legacy-public.key"
        }
    }
    #if os(macOS)
    private func chooseOpen() -> String? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true; panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        return panel.runModal() == .OK ? panel.url?.path : nil
    }
    private func chooseSave(_ name: String, directory: String? = nil) -> String? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        if let directory, !directory.isEmpty { panel.directoryURL = URL(fileURLWithPath: directory, isDirectory: true) }
        return panel.runModal() == .OK ? panel.url?.path : nil
    }
    func browse(_ field: PathField) {
        if locked || !loaded { return }
        choosing = true
        defer { choosing = false }
        let value = saves(field) ? chooseSave(saveName(field)) : chooseOpen()
        if let value { setPath(field, value) }
    }
    #else
    // iOS has no save panel: what NekoKEM writes goes to its own folder, which
    // the Files app shows, and is shared from there or from the result.
    private func chooseSave(_ name: String, directory: String? = nil) -> String? { AppFiles.freePath(name) }
    /// Keys are kept in the app's own storage; a file to encrypt or decrypt only until it is replaced.
    private func chooseOpen(_ field: PathField) async -> String? { await DocumentPicker.open(keep: field != .input) }
    func browse(_ field: PathField) {
        if locked || !loaded { return }
        if saves(field) { fillSaveDefaults(); return }
        choosing = true
        Task {
            let value = await chooseOpen(field)
            choosing = false
            if let value { setPath(field, value) }
        }
    }
    /// The files a key operation writes start in the app's folder: new keys in Keys, exports beside them.
    private func fillSaveDefaults() {
        guard screen == .keygen else { return }
        if keyMode == .generate {
            // Always Documents/Keys: Upgrade and Export leave the keys they opened in the same fields.
            publicPath = AppFiles.keyPath(saveName(.publicPath))
            privatePath = AppFiles.keyPath(saveName(.privatePath))
        } else if keyMode == .export && output.isEmpty {
            output = AppFiles.freePath(saveName(.output))
        }
    }
    #endif

    func changeLanguage(_ tag: String) {
        selectedLanguage = tag
        Task { do { language = try await native { try Backend.setLanguage(tag) } } catch { failure = code(error) } }
    }

    private func invalid(_ message: String, _ field: String) -> String { invalidField = field; return message }
    // Same rule as the native store: 512 code points, no control characters.
    private func invalidNote(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.unicodeScalars.count > 512 || text.unicodeScalars.contains { scalar in
            let value = scalar.value
            return value <= 8 || (0x0b...0x1f).contains(value) || (0x7f...0x9f).contains(value)
        }
    }

    private func validate() -> String? {
        invalidField = nil
        if screen == .contacts {
            if contactPaste { if contactKeyText.isEmpty || contactKeyText.utf8.count > 1_048_576 { return invalid("key-limit", "contactKeyText") } }
            else if contactKeyPath.isEmpty { return invalid("invalid-path", "contactKeyPath") }
            if invalidNote(note) { return invalid("note-limit", "note") }
            return nil
        }
        if password.utf8.count > 1024 { return invalid("password-limit", "password") }
        if confirmation.utf8.count > 1024 { return invalid("password-limit", "confirmation") }
        if newPassword.utf8.count > 1024 { return invalid("password-limit", "newPassword") }
        if screen == .keygen && keyMode == .export && exportPrivate {
            if privatePath.isEmpty { return invalid("invalid-path", "privatePath") }
            if output.isEmpty { return invalid("invalid-path", "output") }
            if password.isEmpty { return invalid("password-empty", "password") }
        } else if screen == .keygen && keyMode == .export {
            if keyPath.isEmpty { return invalid("invalid-path", "keyPath") }
            if output.isEmpty { return invalid("invalid-path", "output") }
        } else if screen == .keygen {
            if publicPath.isEmpty { return invalid("invalid-path", "publicPath") }
            if privatePath.isEmpty { return invalid("invalid-path", "privatePath") }
            if password.isEmpty { return invalid("password-empty", "password") }
            if keyMode == .generate && password != confirmation { return invalid("password-mismatch", "confirmation") }
            if keyMode == .password && newPassword.isEmpty { return invalid("password-empty", "newPassword") }
            if keyMode == .password && newPassword != confirmation { return invalid("password-mismatch", "confirmation") }
        } else if pasteKey {
            if keyText.isEmpty || keyText.utf8.count > 1_048_576 { return invalid("key-limit", "keyText") }
        } else if keyPath.isEmpty { return invalid("invalid-path", "keyPath") }
        return nil
    }

    func refreshContacts() async {
        if demo { contactsLoaded = true; return }
        do {
            let list = try await native { try Backend.contacts() }
            contacts = list.contacts; unreadable = list.unreadable; contactsFailure = nil
        } catch {
            contacts = []; unreadable = 0; contactsFailure = code(error)
        }
        contactsLoaded = true
        // A selected contact that disappeared is deselected and reported, never replaced.
        let listed = selected.filter { id in contacts.contains { $0.id == id } }
        if listed.count != selected.count && !busy {
            selected = listed
            if choosingRecipients && failure == nil { failure = invalid("contact-missing", "contacts") }
        }
    }

    /// The key page's and the fingerprint page's button.
    func submit() {
        if locked || !loaded { return }
        if screen == .contacts { saveContact(); return }
        if screen == .settings || screen == .files { return }
        resetFeedback()
        failure = validate()
        if failure != nil { return }
        jobId = UUID().uuidString
        busy = true; cancelling = false
        let kind = self.kind
        let exporting = kind == .exportLegacy || kind == .exportLegacyPrivate
        let keys = kind == .keygen || kind == .upgrade
        let changing = kind == .changePassword
        let pasting = kind == .fingerprint && pasteKey
        var request = OperationRequest(id: jobId, kind: kind)
        request.output = exporting ? output : ""
        request.keyPath = kind == .exportLegacy || (kind == .fingerprint && !pasting) ? keyPath : ""
        request.publicPath = keys || changing ? publicPath : ""
        request.privatePath = keys || changing || kind == .exportLegacyPrivate ? privatePath : ""
        request.password = passwordRequired ? password : ""
        request.confirmation = kind == .keygen || changing ? confirmation : ""
        request.newPassword = changing ? newPassword : ""
        request.keyText = pasting ? keyText : ""
        request.paste = pasting
        request.replace = kind == .keygen && replaceOffered && replace
        request.overwrite = exporting && overwriteOffered && overwrite
        request.legacyConfirmed = kind == .upgrade && legacyOffered && legacyConfirmed && legacyWait == 0
        withdrawReplace(); withdrawOverwrite(); withdrawLegacy()
        // A password saved for this key is replaced by the new one, so the keychain never fills in a stale one.
        let remember = (keys || kind == .exportLegacyPrivate) && saveToKeychain
            || changing && !demo && (saveToKeychain || PrivateKeyKeychain.exists(privatePath))
        // The native layer keeps its own copy until it finishes; the fields are cleared now.
        clearSecrets()
        let id = jobId
        Task {
            do {
                let sent = request
                let outcome = try await native { [weak self] in
                    try Backend.run(sent) { processed, total in
                        Task { @MainActor in
                            guard let self, self.busy, self.jobId == id else { return }
                            self.progress = (processed, total)
                        }
                    }
                }
                result = outcome
                // A new or upgraded key pair becomes the user's own keys.
                if keys { ownPublicKey = request.publicPath; signKeyPath = request.privatePath; storePreferences() }
                if remember { rememberPassword(request.privatePath, changing ? request.newPassword : request.password) }
                switch kind {
                case .upgrade: successMessage = "keyUpgraded"
                case .changePassword: successMessage = "passwordChanged"
                case .exportLegacy: successMessage = "legacyExported"
                case .exportLegacyPrivate: successMessage = "legacyPrivateExported"
                default: successMessage = "success"
                }
            } catch {
                let message = code(error)
                failure = message
                if kind == .keygen && message == "key-exists" { replaceOffered = true }
                if exporting && message == "output-exists" { overwriteOffered = true }
                if kind == .upgrade && message == "legacy-unconfirmed" {
                    offerLegacy()
                    // Core did not use the password before the warning, so it
                    // stays for the confirmation instead of being typed again.
                    password = request.password
                    saveToKeychain = remember
                }
            }
            busy = false; cancelling = false
            closeIfRequested()
        }
    }

    func clearFile() { if !locked { input = "" } }
    func restoreDefaultKey() { if !locked { otherPrivateKey = "" } }
    func encrypt() { begin(.encrypt) }
    func decrypt() { begin(.decrypt) }
    /// Opens the chosen encrypted file with the user's own key and encrypts it for other recipients.
    func reencrypt() { begin(.reencrypt) }

    private func begin(_ action: Kind) {
        if locked || !loaded || screen != .files { return }
        discardStaged(); resetFeedback(); closeRecipientsNow(); password = ""
        if input.isEmpty { failure = invalid("invalid-path", "input"); return }
        if action == .reencrypt {
            // The file is opened, and signed, with the user's own private key only.
            if !otherPrivateKey.isEmpty { failure = invalid("reencrypt-own-key", "otherPrivateKey"); return }
            if signKeyPath.isEmpty { failure = invalid("sign-key-missing", "signKeyPath"); return }
            fileAction = action
            choosingRecipients = true
            Task { await refreshContacts() }
        } else if action == .encrypt {
            // Signing is never skipped silently: it needs the user's own private key.
            if !unsigned && signKeyPath.isEmpty { failure = invalid("sign-key-missing", "signKeyPath"); return }
            fileAction = action
            choosingRecipients = true
            Task { await refreshContacts() }
        } else {
            if decryptKey.isEmpty { failure = invalid("invalid-path", "otherPrivateKey"); return }
            fileAction = action
            askingPassword = true
        }
    }

    /// The recipient sheet's button. Nothing is ticked for the user; unverified contacts need a second, warned press.
    func confirmRecipients() {
        if locked || !choosingRecipients { return }
        invalidField = nil
        if recipientCount == 0 { failure = invalid("contact-required", "contacts") }
        else if recipientCount > maxRecipients { failure = invalid("recipient-limit", "contacts") }
        else if selectedContacts.count != selected.count { failure = invalid("contact-missing", "contacts") }
        else if ownSelected && ownPublicKey.isEmpty { failure = invalid("invalid-path", "contacts") }
        else { failure = nil }
        if failure != nil { return }
        if !unverifiedChosen.isEmpty && !unverifiedWarned { unverifiedWarned = true; return }
        choosingRecipients = false
        // Re-encryption always opens the file with the private key.
        if signing || fileAction == .reencrypt { askingPassword = true } else { runFile() }
    }

    func confirmPassword() {
        if locked || !askingPassword { return }
        if password.isEmpty { failure = invalid("password-empty", "password"); return }
        if password.utf8.count > 1024 { failure = invalid("password-limit", "password"); return }
        invalidField = nil; failure = nil
        askingPassword = false
        runFile()
    }
    func cancelPassword() { if !locked { password = ""; saveToKeychain = false; keychainNotice = nil; closeRecipients() } }

    private func runFile() {
        guard let action = fileAction else { return }
        let reencrypting = action == .reencrypt
        let encrypting = action == .encrypt || reencrypting
        let sign = encrypting && !unsigned
        let chosen = encrypting ? selectedContacts : []
        let own = encrypting && ownSelected
        let others = encrypting ? otherKeys : []
        let source = input
        jobId = UUID().uuidString
        var request = OperationRequest(id: jobId, kind: action)
        request.input = source
        request.keyPath = encrypting ? (own ? ownPublicKey : "") : decryptKey
        request.password = sign || !encrypting || reencrypting ? password : ""
        request.contacts = chosen.map(\.id)
        request.keyPaths = others
        request.signKeyPath = sign || reencrypting ? signKeyPath : ""
        request.unsigned = encrypting && unsigned
        request.requireSignature = (!encrypting || reencrypting) && requireSignature
        request.omitName = sign && !recordName
        request.stage = true
        let remember = saveToKeychain && !request.password.isEmpty
        let passwordKey = sign || reencrypting ? signKeyPath : decryptKey
        closeRecipientsNow()
        busy = true; cancelling = false
        // The native layer keeps its own copy until it finishes; the field is cleared now.
        clearSecrets()
        let id = jobId
        Task {
            var unavailable = false
            do {
                let sent = request
                let outcome = try await native { [weak self] in
                    try Backend.run(sent) { processed, total in
                        Task { @MainActor in
                            guard let self, self.busy, self.jobId == id else { return }
                            self.progress = (processed, total)
                        }
                    }
                }
                staged = Unsaved(outcome: outcome, kind: action, source: source, contacts: chosen, own: own, others: others)
                // The password opened the key, wherever the output ends up.
                if remember { rememberPassword(passwordKey, request.password) }
                // Every encryption starts with nothing ticked.
                if encrypting { selected = [] }
            } catch {
                let message = code(error)
                failure = message
                // Nothing was encrypted. Deselect the contact that could not be used and
                // require the user to start again with the recipients that remain.
                unavailable = !chosen.isEmpty && Self.contactFailures.contains(message)
                if unavailable {
                    let failed = chosen.first { $0.id == (error as? BridgeFailure)?.contact }
                    failedContact = failed
                    if let failed { selected.removeAll { $0 == failed.id } } else { selected = [] }
                }
            }
            busy = false; cancelling = false; fileAction = nil
            await save()
            if unavailable { await refreshContacts() }
            closeIfRequested()
        }
    }

    /// The chosen place failed or holds a key the operation read: the staged
    /// output stays, so another place can be chosen.
    private static let keptOnFailure: Set<String> = ["save-failed", "output-is-key"]

    /// Asks where the finished file goes, as Android does. Closing the panel gives the result up.
    private func save() async {
        guard let item = staged, !closeRequested else { return }
        choosing = true
        defer { choosing = false }
        let name = item.source.isEmpty ? "file" : fileName(item.source)
        var plain = name.hasSuffix(".nkem") && name.count > 5 ? String(name.dropLast(5)) : name
        // "..nkem" would leave "." and "...nkem" "..", which are no file names.
        if plain == "." || plain == ".." || plain.trimmingCharacters(in: .whitespaces).isEmpty { plain = "file" }
        // A signed file restores the name it recorded, even after a rename.
        // A re-encrypted file keeps its name.
        let suggested = item.kind == .reencrypt ? (name.hasSuffix(".nkem") ? name : name + ".nkem")
            : item.kind == .encrypt ? name + ".nkem"
            : item.outcome.originalName ?? (plain != name ? plain : "decrypted-" + name)
        // The decrypt folder takes the file under a free name; when it cannot be
        // written, the staged file stays and the save panel asks.
        var placed: String?
        let folder = decryptFolder
        if item.kind == .decrypt && !folder.isEmpty {
            do {
                placed = try await native { try Backend.saveOutputIn(folder, suggested) }
                decryptFolderFailed = false
            } catch {
                let message = code(error)
                if !Self.keptOnFailure.contains(message) {
                    failure = message; staged = nil; unsaved = false
                    _ = try? await native { try Backend.discardOutput() }
                    return
                }
                decryptFolderFailed = true
            }
        }
        guard let destination = placed ?? chooseSave(suggested, directory: (item.source as NSString).deletingLastPathComponent) else {
            staged = nil; unsaved = false
            _ = try? await native { try Backend.discardOutput() }
            failure = "cancelled"
            return
        }
        do {
            if placed == nil { try await native { try Backend.saveOutput(destination) } }
            staged = nil; unsaved = false
            var outcome = item.outcome
            outcome.output = destination
            result = outcome
            recipients = item.contacts; ownRecipient = item.own; otherRecipients = item.others
            switch item.kind {
            case .reencrypt: successMessage = item.outcome.format == 5 ? "reencryptedSigned" : "reencryptedUnsigned"
            case .encrypt: successMessage = item.outcome.format == 5 ? "encryptedSigned" : "encryptedUnsigned"
            default: successMessage = "success"
            }
        } catch {
            let message = code(error)
            failure = message
            // The staged file is still there when only the chosen place failed;
            // any other failure gives the output up, and its plaintext is deleted.
            if Self.keptOnFailure.contains(message) { unsaved = true } else {
                staged = nil; unsaved = false
                _ = try? await native { try Backend.discardOutput() }
            }
        }
    }
    func saveAgain() {
        if locked || staged == nil { return }
        failure = nil
        Task { await save(); closeIfRequested() }
    }
    private func discardStaged() {
        if staged == nil { return }
        staged = nil; unsaved = false
        Task { _ = try? await native { try Backend.discardOutput() } }
    }

    private func saveContact() {
        resetFeedback()
        highlighted = nil
        failure = validate()
        if failure != nil { return }
        let paste = contactPaste
        let path = paste ? "" : contactKeyPath
        let text = paste ? contactKeyText : ""
        let noteText = note
        contactKeyText = ""
        contactBusy = true
        Task {
            do {
                let contact = try await native { try Backend.saveContact(keyPath: path, keyText: text, paste: paste, note: noteText) }
                contactKeyPath = ""; note = ""
                successMessage = "contactSaved"
                result = Outcome(fingerprint: contact.fingerprint)
                highlighted = contact.id
            } catch {
                if !askUpgrade(error, path: path, text: paste ? text : nil, note: noteText, fromSigner: false) {
                    let message = code(error)
                    failure = message
                    highlighted = (error as? BridgeFailure)?.contact
                    if message == "note-limit" { invalidField = "note" }
                    else if ["public-key-invalid", "invalid-path", "key-limit", "key-line-limit"].contains(message) { invalidField = paste ? "contactKeyText" : "contactKeyPath" }
                }
            }
            contactBusy = false
            await refreshContacts()
            closeIfRequested()
        }
    }

    // An identity key replacing a legacy contact waits for the user to check its
    // full fingerprint: anyone with the legacy key could attach signing keys.
    private func askUpgrade(_ error: Error, path: String, text: String?, note: String, fromSigner: Bool) -> Bool {
        guard let details = error as? BridgeFailure, details.code == "upgrade-unconfirmed",
              let contact = details.contact, let fingerprint = details.fingerprint else { return false }
        upgradePrompt = UpgradePrompt(keyPath: path, keyText: text, note: note, contact: contact, fingerprint: fingerprint, fromSigner: fromSigner)
        upgradeChecked = false
        return true
    }

    func confirmUpgrade(_ accept: Bool) {
        guard let prompt = upgradePrompt else { return }
        upgradePrompt = nil
        upgradeChecked = false
        if !accept || locked { return }
        contactBusy = true
        failure = nil
        Task {
            do {
                let contact = try await native {
                    try Backend.saveContact(keyPath: prompt.keyPath, keyText: prompt.keyText ?? "", paste: prompt.keyText != nil, note: prompt.note, confirmUpgrade: prompt.fingerprint)
                }
                if prompt.fromSigner { signerSaved = true }
                else {
                    contactKeyPath = ""; note = ""
                    successMessage = "contactSaved"
                    result = Outcome(fingerprint: contact.fingerprint)
                }
                highlighted = contact.id
            } catch { failure = code(error) }
            contactBusy = false
            await refreshContacts()
            closeIfRequested()
        }
    }

    // Saves the public key Core extracted from a valid signature. The user is
    // asked to compare the fingerprint first; later files then show as trusted.
    func saveSigner() {
        guard !locked, let key = result?.signature?.signerKey else { return }
        contactBusy = true
        failure = nil
        Task {
            do {
                let contact = try await native { try Backend.saveContact(keyPath: "", keyText: key, paste: true, note: "") }
                signerSaved = true
                highlighted = contact.id
            } catch {
                if !askUpgrade(error, path: "", text: key, note: "", fromSigner: true) {
                    failure = code(error)
                    if failure == "contact-exists" { failure = nil; signerSaved = true }
                }
            }
            contactBusy = false
            await refreshContacts()
            closeIfRequested()
        }
    }

    func startEdit(_ contact: Contact) {
        if locked { return }
        resetFeedback()
        confirmingDelete = nil
        editing = contact.id
        noteDraft = contact.note
    }
    func cancelEdit() { editing = nil }
    func askDelete(_ contact: Contact) {
        if locked { return }
        resetFeedback()
        editing = nil
        confirmingDelete = contact.id
    }
    func cancelDelete() { confirmingDelete = nil }

    /// One change to a saved contact, reported above the list.
    private func change(_ success: String?, _ work: @escaping @Sendable () throws -> Void, done: @escaping () -> Void = {}) {
        resetFeedback()
        feedback = .list
        contactBusy = true
        Task {
            do {
                try await native(work)
                if let success { successMessage = success; result = Outcome() }
                done()
            } catch { failure = code(error) }
            confirmingDelete = nil
            contactBusy = false
            await refreshContacts()
            closeIfRequested()
        }
    }
    func saveNote(_ contact: Contact) {
        if locked { return }
        if invalidNote(noteDraft) { resetFeedback(); feedback = .list; failure = invalid("note-limit", "noteDraft"); return }
        let draft = noteDraft
        change("noteSaved", { try Backend.updateNote(contact.id, draft) }) { [weak self] in self?.editing = nil; self?.highlighted = contact.id }
    }
    func removeContact(_ contact: Contact) { if !locked { change("contactDeleted", { try Backend.deleteContact(contact.id) }) } }
    func toggleVerified(_ contact: Contact) { if !locked { change(nil, { try Backend.setVerified(contact.id, contact.fingerprint, !contact.verified) }) } }
    /// A scanned fingerprint code marks the contact verified when it matches and clears the mark when it does not.
    func setVerified(_ contact: Contact, _ verified: Bool) {
        if !locked && contact.verified != verified { change(nil, { try Backend.setVerified(contact.id, contact.fingerprint, verified) }) }
    }
    func togglePin(_ contact: Contact) { if !locked { change(nil, { try Backend.setPinned(contact.id, !contact.pinned) }) } }

    func useContact(_ contact: Contact) {
        if locked { return }
        selected = [contact.id]
        switchTo(.files)
    }
    func toggleContact(_ contact: Contact) {
        if locked { return }
        if selected.contains(contact.id) { selected.removeAll { $0 == contact.id } } else if !atRecipientLimit { selected.append(contact.id) }
        unverifiedWarned = false
        edited("contacts")
    }
    func encryptSelected() { if !locked && !selected.isEmpty { switchTo(.files) } }
    func clearSelection() { if !locked { selected = [] } }
    func toggleOwn() {
        if !locked && (ownSelected || !atRecipientLimit) { ownSelected.toggle(); unverifiedWarned = false; edited("contacts") }
    }
    func closeRecipients() { if !locked { closeRecipientsNow(); fileAction = nil; invalidField = nil; failure = nil } }
    private func closeRecipientsNow() { choosingRecipients = false; askingPassword = false; ownSelected = false; otherKeys = []; unverifiedWarned = false }
    func removeOtherKey(_ path: String) { if !locked { otherKeys.removeAll { $0 == path } } }
    /// "Other public key file…": a one-off recipient for this file, never saved.
    func addOtherKey() {
        if locked || atRecipientLimit { return }
        #if os(macOS)
        choosing = true
        defer { choosing = false }
        if let value = chooseOpen(), value != ownPublicKey, !otherKeys.contains(value) { otherKeys.append(value); edited("contacts") }
        #else
        choosing = true
        Task {
            let value = await chooseOpen(.keyPath)
            choosing = false
            if let value, value != ownPublicKey, !otherKeys.contains(value), !atRecipientLimit { otherKeys.append(value); edited("contacts") }
        }
        #endif
    }

    func cancel() {
        if !busy || cancelling || cancelPending { return }
        let id = jobId
        cancelPending = true
        Task {
            let accepted = (try? await native { Bridge.cancel(id) }) ?? false
            if accepted && busy && jobId == id { cancelling = true }
            cancelPending = false
        }
    }

    /// The window's close button and Quit: a running operation is stopped and finishes first.
    func mayClose() -> Bool {
        if Bridge.deferClose() { closeRequested = true; return false }
        leave()
        return true
    }
    private func closeIfRequested() {
        #if os(macOS)
        if closeRequested && Bridge.closeReady() { leave(); NSApp.terminate(nil) }
        #endif
    }
    // An output that was never saved is deleted before the app goes.
    private func leave() {
        clearSecrets()
        // Unconditional: the bridge may still hold an output the page gave up.
        staged = nil; _ = try? Backend.discardOutput()
    }

    // MARK: Fixed states for the screenshots

    func demoContacts() {
        func fake(_ seed: UInt8) -> String { (0..<32).map { String(format: "%02X", UInt8(truncatingIfNeeded: Int(seed) &+ $0 &* 37)) }.joined(separator: ":") }
        contacts = [
            Contact(id: "bob", fingerprint: fake(0x4b), name: "bob.key", note: "Bob", pinned: true),
            Contact(id: "alice", fingerprint: fake(0xa1), name: "alice.key", note: "Alice", verified: true),
            Contact(id: "carol", fingerprint: fake(0x1e), name: "carol.key", note: "Carol"),
        ]
        contactsLoaded = true
    }
    func showDemo(_ name: String) {
        demo = true; loaded = true
        #if os(macOS)
        let home = "/Users/shawn"
        #else
        let home = AppFiles.documents.path
        #endif
        signKeyPath = home + "/Keys/private.key.enc"; ownPublicKey = home + "/Keys/public.key"
        demoContacts()
        choosingRecipients = false; askingPassword = false; fileAction = nil
        #if os(iOS)
        contactPath = []; keysPath = []
        #endif
        ownSelected = false; selected = []; otherKeys = []; unverifiedWarned = false
        input = ""; output = ""; password = ""; otherPrivateKey = ""; saveToKeychain = false
        decryptFolder = name == "settings-decrypt-folder" ? home + "/Downloads/Decrypted" : ""
        availableVersion = ""; availableNotes = []; notesOpen = false
        resetFeedback()
        switch name {
        case "files-empty": screen = .files
        case "files", "encrypt-recipients", "encrypt-warning", "files-password", "files-done":
            screen = .files
            input = name == "files-password" ? home + "/Downloads/report.pdf.nkem" : home + "/Documents/report.pdf"
            if name == "encrypt-recipients" || name == "encrypt-warning" { fileAction = .encrypt; choosingRecipients = true; ownSelected = true; selected = ["alice"] }
            if name == "encrypt-warning" { selected = ["alice", "carol"]; unverifiedWarned = true }
            if name == "files-password" { fileAction = .decrypt; askingPassword = true; password = "demo-password"; saveToKeychain = true }
            if name == "files-done" {
                var done = Outcome()
                done.output = home + "/Documents/report.pdf.nkem"; done.format = 5
                result = done; successMessage = "encryptedSigned"; ownRecipient = true; recipients = [contacts[1]]
            }
        case "keys", "keys-generate":
            screen = .keygen; keyMode = .generate
            #if os(iOS)
            publicPath = ""; privatePath = ""
            fillSaveDefaults()
            if name == "keys-generate" { keysPath = [.generate] }
            #endif
        case "keys-change-password":
            screen = .keygen; keyMode = .password; publicPath = ownPublicKey; privatePath = signKeyPath
            password = "demo-password"; newPassword = "new-demo-password"; confirmation = "new-demo-password"
            #if os(iOS)
            keysPath = [.password]
            #endif
        case "keys-export-private":
            screen = .keygen; keyMode = .export; exportPrivate = true; privatePath = signKeyPath
            output = home + "/Keys/private-5.2.nkpr"
            #if os(iOS)
            keysPath = [.export]
            #endif
        case "fingerprint":
            screen = .fingerprint; keyPath = ownPublicKey
            result = Outcome(fingerprint: contacts[1].fingerprint); result?.canVerify = true
            #if os(iOS)
            keysPath = [.fingerprint]
            #endif
        case "contacts": screen = .contacts
        case "contacts-selected": screen = .contacts; selected = ["alice", "bob"]
        #if os(iOS)
        case "contact-detail": screen = .contacts; contactPath = [.detail("alice")]
        case "contact-verify": screen = .contacts; contactPath = [.detail("alice"), .verify("alice")]
        #endif
        case "update", "update-notes":
            screen = .settings
            availableNotes = [
                NoteLine(kind: "heading", text: "What's new"),
                NoteLine(kind: "text", text: "This release adds release notes to the update prompt."),
                NoteLine(kind: "item", text: "Release notes: folded until opened, then they scroll inside a box of limited height."),
                NoteLine(kind: "item", text: "Check for updates: the notes come in the App's language, Chinese or English."),
                NoteLine(kind: "heading", text: "Compatibility and upgrading"),
                NoteLine(kind: "item", text: "Files and keys are unchanged; NekoKEM 5.2 opens everything this release writes."),
                NoteLine(kind: "item", text: "Download the new version from the release page and verify it before installing."),
                NoteLine(kind: "heading", text: "Platform and validation boundaries"),
                NoteLine(kind: "item", text: "macOS Apple Silicon arm64, GUI minimum macOS 13, ad-hoc signed."),
                NoteLine(kind: "item", text: "Windows 10/11 x64 and Linux x86_64 and aarch64."),
            ]
            notesOpen = name == "update-notes"
            availableVersion = "5.3.0"
        default: screen = .settings
        }
    }
}
