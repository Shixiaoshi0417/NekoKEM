import LocalAuthentication
import MobileCoreServices
import UIKit

/// The system document picker (iOS 11 style, which iOS 12 has), opened over
/// a page. The chosen file is copied into the app, as in the iOS 16 app.
final class FilePicker: NSObject, UIDocumentPickerDelegate {
    private static var current: FilePicker?
    private let keep: Bool
    private let done: (String?) -> Void

    private init(keep: Bool, done: @escaping (String?) -> Void) { self.keep = keep; self.done = done }

    /// Keys are kept in the app's own storage; a file to encrypt or decrypt only until it is replaced.
    static func open(from presenter: UIViewController, keep: Bool, done: @escaping (String?) -> Void) {
        guard current == nil else { return }
        let picker = FilePicker(keep: keep, done: done)
        current = picker
        let controller = UIDocumentPickerViewController(documentTypes: [kUTTypeItem as String], in: .import)
        controller.allowsMultipleSelection = false
        controller.delegate = picker
        presenter.present(controller, animated: true)
    }

    private func finish(_ value: String?) {
        FilePicker.current = nil
        done(value)
    }
    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        finish(urls.first.flatMap { AppFiles.adopt($0, keep: keep) })
    }
    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { finish(nil) }
}

/// Face ID, Touch ID or the passcode before a saved password is filled in.
enum Owner {
    static func authenticate(_ reason: String, done: @escaping (Bool) -> Void) {
        let context = LAContext()
        var unavailable: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &unavailable) else { done(false); return }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { granted, _ in
            DispatchQueue.main.async { done(granted) }
        }
    }
}

/// Asked after Encrypt (to sign) or Decrypt is pressed: the private key's
/// password, with Keychain to save it or fill it in. Nothing is kept here.
final class PasswordController: FormController {
    private let keyPath: String
    private let actionTitle: String
    private let done: (_ password: String, _ remember: Bool) -> Void
    private var password = ""
    private var remember = false
    private var failure: String?
    private var notice: String?

    init(keyPath: String, actionTitle: String, done: @escaping (String, Bool) -> Void) {
        self.keyPath = keyPath; self.actionTitle = actionTitle; self.done = done
        super.init()
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("password")
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self, action: #selector(close))
        navigationItem.rightBarButtonItem = UIBarButtonItem(title: actionTitle, style: .done, target: self, action: #selector(confirm))
    }

    override func build() -> [FormSection] {
        var keychain: [Row] = [
            .toggle(store.t("keychainSave"), remember, enabled: true) { [weak self] in self?.remember = $0 },
            .button(store.t("keychainFill"), .normal, enabled: !keyPath.isEmpty) { [weak self] in self?.fill() },
        ]
        if let notice = notice { keychain.append(.text(store.t(notice), Palette.secondary, .preferredFont(forTextStyle: .footnote))) }
        return [
            FormSection(footer: failure.map(store.t), footerColor: Palette.danger, [
                .field(store.t("password"), secure: true, text: password, enabled: true) { [weak self] in self?.password = $0 },
            ]),
            FormSection(keychain),
        ]
    }

    private func fill() {
        notice = nil
        if store.demo { return }
        let path = keyPath
        Owner.authenticate(store.t("keychainReason")) { [weak self] granted in
            guard let self = self, granted else { return }
            switch PrivateKeyKeychain.read(path) {
            case .password(let saved): self.password = saved
            case .missing: self.notice = "keychainMissing"
            case .failed: self.notice = "keychainFailed"
            }
            self.reload()
        }
    }

    @objc private func confirm() {
        view.endEditing(true)
        if password.isEmpty { failure = "password-empty"; reload(); return }
        if password.utf8.count > 1024 { failure = "password-limit"; reload(); return }
        let value = password, keep = remember
        password = ""
        dismiss(animated: true) { self.done(value, keep) }
    }
    @objc private func close() { password = ""; dismiss(animated: true) }
}

/// The fingerprint as a QR code, black on white so cameras read it.
final class QrController: FormController {
    private let fingerprint: String
    init(fingerprint: String) { self.fingerprint = fingerprint; super.init() }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("qrTitle")
        navigationItem.rightBarButtonItem = UIBarButtonItem(title: store.t("close"), style: .done, target: self, action: #selector(close))
    }
    override func build() -> [FormSection] {
        var rows: [Row] = []
        if let image = FingerprintCode.image(fingerprint) { rows.append(.image(image, 220)) }
        rows.append(.text(FingerprintCode.grid(fingerprint), nil, Palette.mono(15)))
        rows.append(.button(store.t("shareFingerprint"), .normal, enabled: true) { [weak self] in
            guard let self = self else { return }
            self.share(self.fingerprint)
        })
        return [FormSection(rows)]
    }
    @objc private func close() { dismiss(animated: true) }
}

extension UIViewController {
    /// Shows a page in its own navigation bar, over the current one.
    func presentInNavigation(_ controller: UIViewController) {
        let navigation = UINavigationController(rootViewController: controller)
        navigation.modalPresentationStyle = .formSheet
        present(navigation, animated: true)
    }
}
