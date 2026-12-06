import UIKit

/// As on Android: the user's own keys, then one row for each key task.
final class KeysController: FormController {
    private var fingerprint: String?
    private var failure: String?
    private var working = false

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("navKeys")
    }
    override func storeChanged() {
        title = store.t("navKeys")
        super.storeChanged()
    }

    override func build() -> [FormSection] {
        let editable = store.loaded && !working
        let own = store.ownPublicKey
        var mine: [Row] = [
            .action(store.t("myPrivateKey"), store.signKeyPath.isEmpty ? store.t("notSet") : AppFiles.display(store.signKeyPath), enabled: editable) { [weak self] in
                guard let self = self else { return }
                FilePicker.open(from: self, keep: true) { path in if let path = path { self.store.setSignKey(path) } }
            },
            .action(store.t("myPublicKey"), own.isEmpty ? store.t("notSet") : AppFiles.display(own), enabled: editable) { [weak self] in
                guard let self = self else { return }
                FilePicker.open(from: self, keep: true) { path in if let path = path { self.fingerprint = nil; self.store.setOwnPublicKey(path) } }
            },
        ]
        if !own.isEmpty {
            mine.append(.button(store.t("share"), .normal, enabled: editable) { [weak self] in self?.share(URL(fileURLWithPath: own)) })
            mine.append(.button(store.t("showQr"), .normal, enabled: editable) { [weak self] in self?.showFingerprint(own) })
        }
        var sections = [
            FormSection(store.t("settingsKeys"), mine),
            FormSection([
                .action(store.t("keygen"), "", enabled: editable) { [weak self] in self?.navigationController?.pushViewController(GenerateController(), animated: true) },
                .action(store.t("changePassword"), "", enabled: editable) { [weak self] in self?.navigationController?.pushViewController(ChangePasswordController(), animated: true) },
            ]),
        ]
        if let failure = failure { sections.append(FormSection([.text(store.t(failure), Palette.danger, nil)])) }
        return sections
    }

    /// The fingerprint comes from Core, which reads the key file.
    private func showFingerprint(_ path: String) {
        if let fingerprint = fingerprint { presentInNavigation(QrController(fingerprint: fingerprint)); return }
        if store.demo { presentInNavigation(QrController(fingerprint: Demo.fingerprint(9))); return }
        working = true; failure = nil
        reload()
        var request = OperationRequest(id: UUID().uuidString, kind: .fingerprint)
        request.keyPath = path
        store.native({ try Backend.run(request) { _, _ in } }) { [weak self] outcome in
            guard let self = self else { return }
            self.working = false
            switch outcome {
            case .success(let value):
                if let fingerprint = value.fingerprint, FingerprintCode.isFingerprint(fingerprint) {
                    self.fingerprint = fingerprint
                    self.presentInNavigation(QrController(fingerprint: fingerprint))
                } else { self.failure = "public-key-invalid" }
            case .failure(let error): self.failure = self.store.code(error)
            }
            self.reload()
        }
    }
}

/// Shared by the two key tasks: a password form that runs one operation.
class KeyTaskController: FormController {
    var password = "", confirmation = ""
    var remember = false
    var busy = false
    var failure: String?
    var done: String?
    var notice: String?
    var fingerprint: String?

    var editable: Bool { store.loaded && !busy }

    func feedback() -> [FormSection] {
        var sections: [FormSection] = []
        if busy { sections.append(FormSection([.progress(store.t("working"), nil)])) }
        if let failure = failure { sections.append(FormSection([.text(store.t(failure), Palette.danger, nil)])) }
        if let done = done {
            var rows: [Row] = []
            if let fingerprint = fingerprint {
                rows.append(.text(FingerprintCode.grid(fingerprint), nil, Palette.mono(15)))
                if FingerprintCode.isFingerprint(fingerprint) {
                    rows.append(.button(store.t("showQr"), .normal, enabled: true) { [weak self] in self?.presentInNavigation(QrController(fingerprint: fingerprint)) })
                }
            }
            if let notice = notice { rows.append(.text(store.t(notice), notice == "keychainSaved" ? Palette.secondary : Palette.danger, nil)) }
            sections.append(FormSection(store.t(done), rows))
        }
        return sections
    }

    func fillFromKeychain(_ path: String) {
        notice = nil
        if store.demo || path.isEmpty { return }
        Owner.authenticate(store.t("keychainReason")) { [weak self] granted in
            guard let self = self, granted else { return }
            switch PrivateKeyKeychain.read(path) {
            case .password(let saved): self.password = saved; self.failure = nil
            case .missing: self.failure = "keychainMissing"
            case .failed: self.failure = "keychainFailed"
            }
            self.reload()
        }
    }

    /// Runs one key operation; the password fields are cleared at once.
    func run(_ request: OperationRequest, success: String, after: @escaping (Outcome) -> Void) {
        view.endEditing(true)
        busy = true; failure = nil; done = nil; notice = nil; fingerprint = nil
        password = ""; confirmation = ""
        reload()
        if store.demo { return }
        store.native({ try Backend.run(request) { _, _ in } }) { [weak self] outcome in
            guard let self = self else { return }
            self.busy = false
            switch outcome {
            case .success(let value):
                self.done = success
                self.fingerprint = value.fingerprint
                after(value)
            case .failure(let error):
                self.failed(self.store.code(error))
            }
            self.reload()
        }
    }
    func failed(_ code: String) { failure = code }

    func validPasswords(_ values: [String]) -> Bool {
        if values.contains(where: { $0.utf8.count > 1024 }) { failure = "password-limit"; return false }
        return true
    }
}

/// A new key pair in Documents/Keys, which becomes the user's own.
final class GenerateController: KeyTaskController {
    private let publicPath = AppFiles.keyPath("public.key")
    private let privatePath = AppFiles.keyPath("private.key.enc")
    // Offered only after Core found keys at these paths; ticked for each run.
    private var replaceOffered = false
    private var replace = false

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("keygen")
    }

    override func build() -> [FormSection] {
        var sections = [
            FormSection([
                .info(store.t("publicPath"), AppFiles.display(publicPath)),
                .info(store.t("privatePath"), AppFiles.display(privatePath)),
            ]),
        ]
        if replaceOffered {
            sections.append(FormSection(footer: store.t("replaceKeysHint"), footerColor: Palette.danger, [
                .toggle(store.t("replaceKeys"), replace, enabled: editable) { [weak self] in self?.replace = $0; self?.reload() },
            ]))
        }
        sections.append(FormSection([
            .field(store.t("password"), secure: true, text: password, enabled: editable) { [weak self] in self?.password = $0 },
            .field(store.t("confirmation"), secure: true, text: confirmation, enabled: editable) { [weak self] in self?.confirmation = $0 },
            .toggle(store.t("keychainSave"), remember, enabled: editable) { [weak self] in self?.remember = $0 },
        ]))
        sections += feedback()
        sections.append(FormSection([
            .button(store.t(busy ? "working" : (replace ? "replaceKeysAction" : "keygen")), replace ? .destructive : .prominent, enabled: editable) { [weak self] in self?.submit() },
        ]))
        return sections
    }

    private func submit() {
        guard editable else { return }
        if password.isEmpty { failure = "password-empty"; reload(); return }
        if password != confirmation { failure = "password-mismatch"; reload(); return }
        if !validPasswords([password, confirmation]) { reload(); return }
        var request = OperationRequest(id: UUID().uuidString, kind: .keygen)
        request.publicPath = publicPath; request.privatePath = privatePath
        request.password = password; request.confirmation = confirmation
        request.replace = replaceOffered && replace
        replaceOffered = false; replace = false
        let secret = password, keep = remember
        let publicKey = publicPath, privateKey = privatePath
        run(request, success: "success") { [weak self] _ in
            guard let self = self else { return }
            self.store.setOwnKeys(publicKey: publicKey, privateKey: privateKey)
            if keep { self.notice = PrivateKeyKeychain.save(privateKey, secret) ? "keychainSaved" : "keychainNotSaved" }
        }
    }
    override func failed(_ code: String) {
        super.failed(code)
        if code == "key-exists" { replaceOffered = true }
    }

    func showDemo() { password = "password"; confirmation = "password"; reload() }
}

/// A new password for an existing private key; the keys stay the same.
final class ChangePasswordController: KeyTaskController {
    private var publicPath = ""
    private var privatePath = ""
    private var newPassword = ""

    override func viewDidLoad() {
        publicPath = store.ownPublicKey; privatePath = store.signKeyPath
        super.viewDidLoad()
        title = store.t("changePassword")
    }

    override func build() -> [FormSection] {
        var sections = [
            FormSection([
                .action(store.t("publicKey"), publicPath.isEmpty ? store.t("notSet") : AppFiles.display(publicPath), enabled: editable) { [weak self] in
                    guard let self = self else { return }
                    FilePicker.open(from: self, keep: true) { path in if let path = path { self.publicPath = path; self.reload() } }
                },
                .action(store.t("privateKey"), privatePath.isEmpty ? store.t("notSet") : AppFiles.display(privatePath), enabled: editable) { [weak self] in
                    guard let self = self else { return }
                    FilePicker.open(from: self, keep: true) { path in if let path = path { self.privatePath = path; self.reload() } }
                },
            ]),
            FormSection([
                .field(store.t("currentPassword"), secure: true, text: password, enabled: editable) { [weak self] in self?.password = $0 },
                .field(store.t("newPassword"), secure: true, text: newPassword, enabled: editable) { [weak self] in self?.newPassword = $0 },
                .field(store.t("confirmation"), secure: true, text: confirmation, enabled: editable) { [weak self] in self?.confirmation = $0 },
                .toggle(store.t("keychainSave"), remember, enabled: editable) { [weak self] in self?.remember = $0 },
                .button(store.t("keychainFill"), .normal, enabled: editable && !privatePath.isEmpty) { [weak self] in
                    guard let self = self else { return }
                    self.fillFromKeychain(self.privatePath)
                },
            ]),
        ]
        sections += feedback()
        sections.append(FormSection([
            .button(store.t(busy ? "working" : "changePassword"), .prominent, enabled: editable) { [weak self] in self?.submit() },
        ]))
        return sections
    }

    private func submit() {
        guard editable else { return }
        if publicPath.isEmpty || privatePath.isEmpty { failure = "invalid-path"; reload(); return }
        if password.isEmpty || newPassword.isEmpty { failure = "password-empty"; reload(); return }
        if newPassword != confirmation { failure = "password-mismatch"; reload(); return }
        if !validPasswords([password, newPassword, confirmation]) { reload(); return }
        var request = OperationRequest(id: UUID().uuidString, kind: .changePassword)
        request.publicPath = publicPath; request.privatePath = privatePath
        request.password = password; request.newPassword = newPassword; request.confirmation = confirmation
        let secret = newPassword, path = privatePath
        // A password saved for this key is replaced, so Keychain never fills in a stale one.
        let keep = !store.demo && (remember || PrivateKeyKeychain.exists(path))
        newPassword = ""
        run(request, success: "passwordChanged") { [weak self] _ in
            guard let self = self else { return }
            self.fingerprint = nil
            if keep { self.notice = PrivateKeyKeychain.save(path, secret) ? "keychainSaved" : "keychainNotSaved" }
        }
    }
}
