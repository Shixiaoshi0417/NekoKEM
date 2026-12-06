import UIKit

/// As on Android: the chosen file with Encrypt and Decrypt, then the private
/// key that decrypts, then the outcome. Recipients and the password are asked
/// for over the page. What NekoKEM writes goes to its Documents folder, which
/// the Files app shows.
final class FilesController: FormController {
    private var input = ""
    /// Decryption uses the user's own private key unless another is chosen for now.
    private var otherPrivateKey = ""
    private var decryptKey: String { otherPrivateKey.isEmpty ? store.signKeyPath : otherPrivateKey }
    private var busy = false
    private var cancelling = false
    private var jobId = ""
    private var progress: Float?
    private var failure: String?
    private var failedContact: Contact?
    private var result: Outcome?
    private var successMessage = "success"
    private var recipientNames: [String] = []
    private var signerSaved = false
    private var keychainNotice: String?

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("navFiles")
    }
    override func storeChanged() {
        title = store.t("navFiles")
        super.storeChanged()
    }

    private var editable: Bool { store.loaded && !busy }

    override func build() -> [FormSection] {
        let chosen = !input.isEmpty
        var file: [Row] = [
            .subtitle(chosen ? fileName(input) : store.t("noFileSelected"), chosen ? AppFiles.display(input) : ""),
            .action(store.t("selectFile"), "", enabled: editable) { [weak self] in self?.chooseInput() },
        ]
        if chosen { file.append(.button(store.t("clearSelection"), .normal, enabled: editable) { [weak self] in self?.setInput("") }) }
        file.append(.button(store.t("encryptAction"), .prominent, enabled: editable && chosen) { [weak self] in self?.encrypt() })
        file.append(.button(store.t("decryptAction"), .prominent, enabled: editable && chosen) { [weak self] in self?.decrypt() })

        let other = !otherPrivateKey.isEmpty
        var key: [Row] = [
            .subtitle(store.t("keySourceLine").replacingOccurrences(of: "{source}", with: store.t(other ? "keySourceChosen" : "myPrivateKey")),
                      store.t("keyFileLine").replacingOccurrences(of: "{file}", with: decryptKey.isEmpty ? store.t("notSet") : AppFiles.display(decryptKey))),
            .action(store.t("selectOtherPrivateKey"), "", enabled: editable) { [weak self] in
                guard let self = self else { return }
                FilePicker.open(from: self, keep: true) { path in if let path = path { self.otherPrivateKey = path; self.reload() } }
            },
        ]
        if other { key.append(.button(store.t("restoreDefaultPrivateKey"), .normal, enabled: editable) { [weak self] in self?.otherPrivateKey = ""; self?.reload() }) }

        var sections = [
            FormSection(footer: store.unsigned ? store.t("unsignedWarning") : nil, footerColor: Palette.danger, file),
            FormSection(store.t("decryptKeyTitle"), key),
        ]
        if busy {
            let title = store.t(cancelling ? "cancelling" : (progress != nil ? "progress" : "preparing"))
            sections.append(FormSection([
                .progress(title, progress),
                .button(store.t("cancel"), .destructive, enabled: !cancelling) { [weak self] in self?.cancel() },
            ]))
        }
        if let notice = keychainNotice {
            sections.append(FormSection([.text(store.t(notice), notice == "keychainSaved" ? Palette.secondary : Palette.danger, nil)]))
        }
        if let failure = failure {
            var rows: [Row] = [.text(store.t(failure), failure == "cancelled" ? nil : Palette.danger, nil)]
            if let contact = failedContact {
                rows.append(.info(store.t("recipient"), store.label(contact)))
                rows.append(.text(contact.fingerprint, Palette.secondary, Palette.mono(12)))
            }
            sections.append(FormSection(rows))
        }
        if let result = result { sections += resultSections(result) }
        return sections
    }

    private func resultSections(_ result: Outcome) -> [FormSection] {
        var rows: [Row] = []
        if let output = result.output {
            rows.append(.info(store.t("selectedFile"), AppFiles.display(output)))
            rows.append(.button(store.t("share"), .normal, enabled: true) { [weak self] in self?.share(URL(fileURLWithPath: output)) })
        }
        if !recipientNames.isEmpty {
            rows.append(.subtitle(store.t(recipientNames.count > 1 ? "recipients" : "recipient"), recipientNames.joined(separator: ", ")))
        }
        if result.canVerify == false { rows.append(.text(store.t("legacyKeyHint"), Palette.danger, .preferredFont(forTextStyle: .footnote))) }
        if result.keyUpdated { rows.append(.text(store.t("keyUpdated"), nil, .preferredFont(forTextStyle: .footnote))) }
        var sections = [FormSection(store.t(successMessage), rows)]
        if let signature = result.signature {
            let title = signature.status == "trusted" ? "signatureTrusted" : (signature.status == "untrusted" ? "signatureUntrusted" : "signatureNone")
            var signed: [Row] = []
            switch signature.status {
            case "trusted": signed.append(.info(store.t("signer"), store.contact(signature.contact ?? "").map(store.label) ?? store.t("savedContact")))
            case "untrusted": signed.append(.text(store.t("signatureUntrustedHint"), nil, nil))
            default: signed.append(.text(store.t("signatureNoneHint"), nil, nil))
            }
            if let fingerprint = signature.fingerprint { signed.append(.text(fingerprint, Palette.secondary, Palette.mono(12))) }
            if signerSaved { signed.append(.text(store.t("signerSaved"), Palette.secondary, nil)) }
            else if let key = signature.signerKey { signed.append(.button(store.t("saveSigner"), .normal, enabled: editable) { [weak self] in self?.saveSigner(key) }) }
            sections.append(FormSection(store.t(title), signed))
        }
        return sections
    }

    private func resetFeedback() {
        failure = nil; failedContact = nil; result = nil; recipientNames = []; signerSaved = false; keychainNotice = nil; progress = nil
        successMessage = "success"
    }
    private func setInput(_ path: String) { input = path; resetFeedback(); reload() }
    private func chooseInput() { FilePicker.open(from: self, keep: false) { [weak self] path in if let path = path { self?.setInput(path) } } }

    // MARK: Encrypt and decrypt

    func encrypt() {
        guard editable, !input.isEmpty else { return }
        resetFeedback()
        // Signing is never skipped silently: it needs the user's own private key.
        if !store.unsigned && store.signKeyPath.isEmpty { failure = "sign-key-missing"; reload(); return }
        reload()
        let chooser = RecipientsController { [weak self] choice in self?.recipientsChosen(choice) }
        presentInNavigation(chooser)
    }

    private func recipientsChosen(_ choice: RecipientsController.Choice) {
        if store.unsigned { run(.encrypt, choice: choice, password: "", remember: false); return }
        let key = store.signKeyPath
        presentInNavigation(PasswordController(keyPath: key, actionTitle: store.t("encryptAction")) { [weak self] password, remember in
            self?.run(.encrypt, choice: choice, password: password, remember: remember)
        })
    }

    func decrypt() {
        guard editable, !input.isEmpty else { return }
        resetFeedback()
        if decryptKey.isEmpty { failure = "invalid-path"; reload(); return }
        reload()
        presentInNavigation(PasswordController(keyPath: decryptKey, actionTitle: store.t("decryptAction")) { [weak self] password, remember in
            self?.run(.decrypt, choice: nil, password: password, remember: remember)
        })
    }

    private func run(_ action: Kind, choice: RecipientsController.Choice?, password: String, remember: Bool) {
        guard editable else { return }
        let encrypting = action == .encrypt
        let sign = encrypting && !store.unsigned
        let chosen = choice?.contacts ?? []
        jobId = UUID().uuidString
        var request = OperationRequest(id: jobId, kind: action)
        request.input = input
        request.keyPath = encrypting ? (choice?.own == true ? store.ownPublicKey : "") : decryptKey
        request.password = sign || !encrypting ? password : ""
        request.contacts = chosen.map { $0.id }
        request.keyPaths = choice?.others ?? []
        request.signKeyPath = sign ? store.signKeyPath : ""
        request.unsigned = encrypting && store.unsigned
        request.requireSignature = !encrypting && store.requireSignature
        request.omitName = sign && !store.recordName
        request.stage = true
        let passwordKey = sign ? store.signKeyPath : decryptKey
        let names = (choice?.own == true ? [store.t("myPublicKey")] : []) + (choice?.others ?? []).map(fileName) + chosen.map(store.label)
        let source = input
        busy = true; cancelling = false; progress = nil
        reload()
        let id = jobId
        if store.demo { return }
        let sent = request
        store.native({ () -> (Outcome, String) in
            let outcome = try Backend.run(sent) { processed, total in
                DispatchQueue.main.async { [weak self] in
                    guard let self = self, self.busy, self.jobId == id, total > 0 else { return }
                    self.progress = Float(min(processed, total)) / Float(total)
                    self.reload()
                }
            }
            // iOS has no save panel: the file goes to Documents under a name not taken yet.
            let destination = AppFiles.freePath(FilesController.suggestedName(source, action, outcome))
            do { try Backend.saveOutput(destination) } catch { _ = try? Backend.discardOutput(); throw error }
            return (outcome, destination)
        }) { [weak self] outcome in
            guard let self = self else { return }
            self.busy = false; self.cancelling = false
            switch outcome {
            case .success(let (value, destination)):
                var shown = value
                shown.output = destination
                self.result = shown
                self.recipientNames = names
                self.successMessage = !encrypting ? "success" : (value.format == 5 ? "encryptedSigned" : "encryptedUnsigned")
                if remember { self.keychainNotice = PrivateKeyKeychain.save(passwordKey, password) ? "keychainSaved" : "keychainNotSaved" }
                if encrypting { self.store.selected = [] }
            case .failure(let error):
                let message = self.store.code(error)
                self.failure = message
                // Nothing was encrypted: the contact that could not be used is named and deselected.
                if !chosen.isEmpty && ["contact-missing", "contact-invalid", "contact-mismatch", "contact-storage"].contains(message) {
                    let failed = chosen.first { $0.id == (error as? BridgeFailure)?.contact }
                    self.failedContact = failed
                    if let failed = failed { self.store.selected.removeAll { $0 == failed.id } } else { self.store.selected = [] }
                    self.store.refreshContacts()
                }
            }
            self.reload()
        }
    }

    /// The encrypted file adds .nkem; a decrypted one takes back the name the file recorded, or drops .nkem.
    static func suggestedName(_ source: String, _ action: Kind, _ outcome: Outcome) -> String {
        let name = source.isEmpty ? "file" : fileName(source)
        if action == .encrypt { return name + ".nkem" }
        var plain = name.hasSuffix(".nkem") && name.count > 5 ? String(name.dropLast(5)) : name
        if plain == "." || plain == ".." || plain.trimmingCharacters(in: .whitespaces).isEmpty { plain = "file" }
        return outcome.originalName ?? (plain != name ? plain : "decrypted-" + name)
    }

    private func cancel() {
        guard busy, !cancelling else { return }
        let id = jobId
        store.native({ Bridge.cancel(id) }) { [weak self] accepted in
            guard let self = self, case .success(true) = accepted, self.busy, self.jobId == id else { return }
            self.cancelling = true
            self.reload()
        }
    }

    // MARK: Signer

    /// Saves the public key Core extracted from a valid signature, after the user compared the fingerprint.
    private func saveSigner(_ key: String, confirmUpgrade: String = "") {
        busy = true
        reload()
        store.native({ try Backend.saveContact(keyPath: "", keyText: key, paste: true, note: "", confirmUpgrade: confirmUpgrade) }) { [weak self] outcome in
            guard let self = self else { return }
            self.busy = false
            switch outcome {
            case .success: self.signerSaved = true
            case .failure(let error):
                if let details = error as? BridgeFailure, details.code == "upgrade-unconfirmed", let fingerprint = details.fingerprint {
                    let name = self.store.contact(details.contact ?? "").map(self.store.label) ?? self.store.t("savedContact")
                    ContactsController.askUpgrade(from: self, name: name, fingerprint: fingerprint) { self.saveSigner(key, confirmUpgrade: fingerprint) }
                } else if self.store.code(error) == "contact-exists" {
                    self.signerSaved = true
                } else {
                    self.failure = self.store.code(error)
                }
            }
            self.store.refreshContacts()
            self.reload()
        }
    }

    // MARK: Screenshots

    func showDemo(_ page: String) {
        input = AppFiles.documents.appendingPathComponent("report.pdf").path
        switch page {
        case "files-empty": input = ""
        case "files-busy": busy = true; progress = 0.42
        case "files-done":
            var outcome = Outcome()
            outcome.output = AppFiles.documents.appendingPathComponent("report.pdf.nkem").path
            outcome.format = 5
            result = outcome
            successMessage = "encryptedSigned"
            recipientNames = [store.t("myPublicKey"), "Alice"]
        case "files-decrypted":
            var outcome = Outcome()
            outcome.output = AppFiles.documents.appendingPathComponent("report.pdf").path
            outcome.signature = Signature(status: "trusted", fingerprint: Demo.fingerprint(1), contact: "alice", signerKey: nil)
            result = outcome
        default: break
        }
        reload()
        // The outcome is under the form: show it.
        if page != "files" && page != "files-empty" && isViewLoaded {
            DispatchQueue.main.async {
                let last = self.tableView.numberOfSections - 1
                if last >= 0 { self.tableView.scrollToRow(at: IndexPath(row: 0, section: last), at: .top, animated: false) }
            }
        }
    }
}

/// Asked when Encrypt is pressed: own key first, then pinned contacts, then
/// the rest, then public key files added for this file alone.
final class RecipientsController: FormController {
    struct Choice { var own: Bool; var contacts: [Contact]; var others: [String] }
    private let done: (Choice) -> Void
    private var own = false
    private var others: [String] = []
    private var warned = false
    private var failure: String?

    init(done: @escaping (Choice) -> Void) { self.done = done; super.init() }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    private var count: Int { store.selected.count + others.count + (own ? 1 : 0) }
    private var full: Bool { count >= maxRecipients }
    private var unverified: [Contact] { store.selected.compactMap(store.contact).filter { !$0.verified } }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("chooseRecipients")
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self, action: #selector(close))
        updateButton()
        store.refreshContacts()
    }

    private func updateButton() {
        let showWarning = warned && !unverified.isEmpty
        let item = UIBarButtonItem(title: store.t(showWarning ? "encryptAnyway" : "encryptAction"), style: .done, target: self, action: #selector(confirm))
        if showWarning { item.tintColor = Palette.danger }
        navigationItem.rightBarButtonItem = item
    }

    override func reload() {
        super.reload()
        if isViewLoaded { updateButton() }
    }

    override func build() -> [FormSection] {
        var rows: [Row] = []
        if !store.ownPublicKey.isEmpty {
            rows.append(.toggle(store.t("myPublicKey") + " · " + store.t("appDefault"), own, enabled: own || !full) { [weak self] value in
                self?.own = value; self?.changed()
            })
        }
        for contact in store.sortedContacts {
            let chosen = store.selected.contains(contact.id)
            let mark = (contact.verified ? "✓ " : "") + store.label(contact) + (contact.pinned ? " · " + store.t("pinnedMark") : "")
            rows.append(.toggle(mark, chosen, enabled: chosen || !full) { [weak self] value in
                guard let self = self else { return }
                if value { if !self.store.selected.contains(contact.id) { self.store.selected.append(contact.id) } }
                else { self.store.selected.removeAll { $0 == contact.id } }
                self.changed()
            })
        }
        for path in others {
            rows.append(.toggle(fileName(path) + " · " + store.t("otherKeyFile"), true, enabled: true) { [weak self] _ in
                self?.others.removeAll { $0 == path }; self?.changed()
            })
        }
        var sections = [
            FormSection(footer: "\(count) / \(maxRecipients)", rows),
            FormSection([.action(store.t("otherKeyFile"), "", enabled: !full) { [weak self] in self?.addOther() }]),
        ]
        var notes: [Row] = []
        if let failure = store.contactsFailure ?? failure { notes.append(.text(store.t(failure), Palette.danger, nil)) }
        if store.unreadable > 0 {
            notes.append(.text(store.t("contactUnreadable").replacingOccurrences(of: "{count}", with: String(store.unreadable)), Palette.danger, nil))
        }
        if warned && !unverified.isEmpty {
            notes.append(.text(store.t("unverifiedMessage").replacingOccurrences(of: "{names}", with: unverified.map(store.label).joined(separator: ", ")), Palette.danger, nil))
        }
        sections.append(FormSection(notes))
        return sections
    }

    private func changed() { warned = false; failure = nil; reload() }

    private func addOther() {
        FilePicker.open(from: self, keep: true) { [weak self] path in
            guard let self = self, let path = path, path != self.store.ownPublicKey, !self.others.contains(path), !self.full else { return }
            self.others.append(path)
            self.changed()
        }
    }

    /// Nothing is ticked for the user; unverified contacts need a second, warned press.
    @objc private func confirm() {
        let contacts = store.selected.compactMap(store.contact)
        if count == 0 { failure = "contact-required" }
        else if count > maxRecipients { failure = "recipient-limit" }
        else if contacts.count != store.selected.count { failure = "contact-missing" }
        else { failure = nil }
        if failure != nil { reload(); return }
        if !unverified.isEmpty && !warned { warned = true; reload(); return }
        let choice = Choice(own: own, contacts: contacts, others: others)
        dismiss(animated: true) { self.done(choice) }
    }
    @objc private func close() { dismiss(animated: true) }
}
