import AVFoundation
import UIKit

/// The saved public keys, pinned first. Each opens its own page.
final class ContactsController: FormController {
    override func viewDidLoad() {
        super.viewDidLoad()
        navigationItem.rightBarButtonItem = UIBarButtonItem(barButtonSystemItem: .add, target: self, action: #selector(add))
        updateTitle()
    }
    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        store.refreshContacts()
    }
    override func storeChanged() {
        updateTitle()
        super.storeChanged()
    }
    private func updateTitle() {
        title = store.t("navContacts")
        navigationItem.rightBarButtonItem?.isEnabled = store.loaded
    }

    override func build() -> [FormSection] {
        let rows: [Row] = store.sortedContacts.map { contact in
            let title = (contact.verified ? "✓ " : "") + store.label(contact) + (contact.pinned ? " · " + store.t("pinnedMark") : "")
            return .action(title, FingerprintCode.short(contact.fingerprint), enabled: true) { [weak self] in
                self?.navigationController?.pushViewController(ContactController(id: contact.id), animated: true)
            }
        }
        var notes: [Row] = []
        if let failure = store.contactsFailure { notes.append(.text(store.t(failure), Palette.danger, nil)) }
        if store.unreadable > 0 {
            notes.append(.text(store.t("contactUnreadable").replacingOccurrences(of: "{count}", with: String(store.unreadable)), Palette.danger, nil))
        }
        if rows.isEmpty && store.contactsFailure == nil { notes.append(.text(store.t("noContacts"), Palette.secondary, nil)) }
        return [FormSection(notes), FormSection(rows)]
    }

    @objc private func add() { presentInNavigation(AddContactController()) }

    /// An identity key replacing a legacy contact waits for the user to check its full fingerprint.
    static func askUpgrade(from presenter: UIViewController, name: String, fingerprint: String, accept: @escaping () -> Void) {
        let store = Store.shared
        let message = store.t("upgradeText") + "\n\n" + fingerprint + "\n\n" + store.t("upgradeCheck")
        let controller = UIAlertController(title: store.t("upgradeTitle").replacingOccurrences(of: "{name}", with: name), message: message, preferredStyle: .alert)
        controller.addAction(UIAlertAction(title: store.t("upgradeAccept"), style: .destructive) { _ in accept() })
        controller.addAction(UIAlertAction(title: store.t("cancel"), style: .cancel))
        presenter.present(controller, animated: true)
    }
}

/// One contact: its fingerprint, verification and the changes it allows.
final class ContactController: FormController {
    private let id: String
    private var busy = false
    private var failure: String?

    init(id: String) { self.id = id; super.init() }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("navContacts")
    }

    override func build() -> [FormSection] {
        guard let contact = store.contact(id) else { return [] }
        let editable = store.loaded && !busy
        let verifiable = contact.canVerify && FingerprintCode.isFingerprint(contact.fingerprint)
        var about: [Row] = [.subtitle(store.label(contact), contact.name.isEmpty ? store.t("pastedKey") : store.t("sourceFile") + ": " + contact.name)]
        about.append(.text(store.t(contact.canVerify ? "contactVerifies" : "contactLegacy"), contact.canVerify ? Palette.secondary : Palette.danger, .preferredFont(forTextStyle: .footnote)))
        var verify: [Row] = [.text(FingerprintCode.grid(contact.fingerprint), nil, Palette.mono(15))]
        if verifiable { verify.append(.button(store.t("scanFingerprint"), .prominent, enabled: editable) { [weak self] in self?.scan(contact) }) }
        verify.append(.button(store.t(contact.verified ? "unmarkVerified" : "markVerified"), .normal, enabled: editable) { [weak self] in
            self?.change { try Backend.setVerified(contact.id, contact.fingerprint, !contact.verified) }
        })
        var sections = [
            FormSection(about),
            FormSection(store.t("verifyFingerprint"), verify),
            FormSection([
                .button(store.t("useContact"), .normal, enabled: editable) { [weak self] in self?.use(contact) },
                .button(store.t("editNote"), .normal, enabled: editable) { [weak self] in self?.editNote(contact) },
                .button(store.t(contact.pinned ? "unpinContact" : "pinContact"), .normal, enabled: editable) { [weak self] in
                    self?.change { try Backend.setPinned(contact.id, !contact.pinned) }
                },
                .button(store.t("deleteContact"), .destructive, enabled: editable) { [weak self] in self?.delete(contact) },
            ]),
        ]
        if let failure = failure { sections.insert(FormSection([.text(store.t(failure), Palette.danger, nil)]), at: 0) }
        return sections
    }

    private func change(_ work: @escaping () throws -> Void, done: (() -> Void)? = nil) {
        busy = true; failure = nil
        reload()
        store.changeContact(work) { [weak self] failure in
            guard let self = self else { return }
            self.busy = false
            self.failure = failure
            self.reload()
            if failure == nil { done?() }
        }
    }

    /// Encrypt for this contact: back to Files with it ticked.
    private func use(_ contact: Contact) {
        store.selected = [contact.id]
        navigationController?.popToRootViewController(animated: false)
        tabBarController?.selectedIndex = 0
    }

    private func editNote(_ contact: Contact) {
        let controller = UIAlertController(title: store.t("editNote"), message: nil, preferredStyle: .alert)
        controller.addTextField { field in field.text = contact.note; field.placeholder = self.store.t("note") }
        controller.addAction(UIAlertAction(title: store.t("cancel"), style: .cancel))
        controller.addAction(UIAlertAction(title: store.t("saveNote"), style: .default) { [weak self, weak controller] _ in
            let note = controller?.textFields?.first?.text ?? ""
            if invalidNote(note) { self?.failure = "note-limit"; self?.reload(); return }
            self?.change { try Backend.updateNote(contact.id, note) }
        })
        present(controller, animated: true)
    }

    private func delete(_ contact: Contact) {
        let controller = UIAlertController(title: store.t("deletePrompt"), message: nil, preferredStyle: .actionSheet)
        controller.addAction(UIAlertAction(title: store.t("confirmDelete"), style: .destructive) { [weak self] _ in
            self?.change({ try Backend.deleteContact(contact.id) }) { self?.navigationController?.popViewController(animated: true) }
        })
        controller.addAction(UIAlertAction(title: store.t("cancel"), style: .cancel))
        if let popover = controller.popoverPresentationController {
            popover.sourceView = view
            popover.sourceRect = CGRect(x: view.bounds.midX, y: view.bounds.midY, width: 1, height: 1)
            popover.permittedArrowDirections = []
        }
        present(controller, animated: true)
    }

    /// A matching code marks the contact verified; a different one clears the mark.
    private func scan(_ contact: Contact) {
        let scanner = ScannerController(name: store.label(contact)) { [weak self] text in
            guard let self = self else { return }
            let name = self.store.label(contact)
            switch FingerprintCode.check(text, contact.fingerprint) {
            case .match:
                if !contact.verified { self.change { try Backend.setVerified(contact.id, contact.fingerprint, true) } }
                self.alert(self.store.t("scanMatchTitle"), self.store.t("scanMatch").replacingOccurrences(of: "{name}", with: name))
            case .mismatch(let scanned):
                if contact.verified { self.change { try Backend.setVerified(contact.id, contact.fingerprint, false) } }
                let lines = [self.store.t("scanMismatch").replacingOccurrences(of: "{name}", with: name),
                             self.store.t("scanSavedLine").replacingOccurrences(of: "{name}", with: contact.fingerprint),
                             self.store.t("scanScannedLine").replacingOccurrences(of: "{name}", with: scanned)]
                self.alert(self.store.t("scanMismatchTitle"), lines.joined(separator: "\n\n"))
            case .invalid:
                self.alert(self.store.t("scanInvalidTitle"), self.store.t("scanInvalid"))
            }
        }
        present(scanner, animated: true)
    }
}

/// Same rule as the native store: 512 code points, no control characters.
func invalidNote(_ text: String) -> Bool {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.unicodeScalars.count > 512 || text.unicodeScalars.contains { scalar in
        let value = scalar.value
        return value <= 8 || (0x0b...0x1f).contains(value) || (0x7f...0x9f).contains(value)
    }
}

/// Adding a contact from a key file or pasted text, with an optional note.
final class AddContactController: FormController {
    private var paste = false
    private var keyPath = ""
    private var keyText = ""
    private var note = ""
    private var busy = false
    private var failure: String?

    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("addContact")
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self, action: #selector(close))
        navigationItem.rightBarButtonItem = UIBarButtonItem(title: store.t("saveContact"), style: .done, target: self, action: #selector(save))
    }

    override func build() -> [FormSection] {
        let editable = store.loaded && !busy
        var source: [Row] = []
        if paste { source.append(.textView(keyText, enabled: editable) { [weak self] in self?.keyText = $0 }) }
        else {
            source.append(.action(store.t("publicKey"), keyPath.isEmpty ? store.t("notSet") : fileName(keyPath), enabled: editable) { [weak self] in
                guard let self = self else { return }
                FilePicker.open(from: self, keep: true) { path in if let path = path { self.keyPath = path; self.failure = nil; self.reload() } }
            })
        }
        source.append(.field(store.t("note"), secure: false, text: note, enabled: editable) { [weak self] in self?.note = $0 })
        var sections = [
            FormSection([.segments([store.t("path"), store.t("paste")], paste ? 1 : 0, enabled: editable) { [weak self] index in
                self?.paste = index == 1; self?.keyText = ""; self?.failure = nil; self?.reload()
            }]),
            FormSection(source),
        ]
        if busy { sections.append(FormSection([.progress(store.t("working"), nil)])) }
        if let failure = failure { sections.append(FormSection([.text(store.t(failure), Palette.danger, nil)])) }
        return sections
    }

    @objc private func save() { submit(confirmUpgrade: "") }

    private func submit(confirmUpgrade: String) {
        view.endEditing(true)
        guard !busy else { return }
        if paste { if keyText.isEmpty || keyText.utf8.count > 1_048_576 { failure = "key-limit"; reload(); return } }
        else if keyPath.isEmpty { failure = "invalid-path"; reload(); return }
        if invalidNote(note) { failure = "note-limit"; reload(); return }
        busy = true; failure = nil
        reload()
        let paste = self.paste, path = paste ? "" : keyPath, text = paste ? keyText : "", note = self.note
        store.native({ try Backend.saveContact(keyPath: path, keyText: text, paste: paste, note: note, confirmUpgrade: confirmUpgrade) }) { [weak self] outcome in
            guard let self = self else { return }
            self.busy = false
            switch outcome {
            case .success:
                self.store.refreshContacts()
                self.dismiss(animated: true)
                return
            case .failure(let error):
                if let details = error as? BridgeFailure, details.code == "upgrade-unconfirmed", let fingerprint = details.fingerprint {
                    let name = self.store.contact(details.contact ?? "").map(self.store.label) ?? self.store.t("savedContact")
                    ContactsController.askUpgrade(from: self, name: name, fingerprint: fingerprint) { self.submit(confirmUpgrade: fingerprint) }
                } else {
                    self.failure = self.store.code(error)
                }
            }
            self.reload()
        }
    }

    @objc private func close() { keyText = ""; dismiss(animated: true) }
}

/// The camera, full screen, until it reads one QR code. Frames are read in memory and never stored.
final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let name: String
    private let found: (String) -> Void
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private let message = UILabel()
    private var done = false

    init(name: String, found: @escaping (String) -> Void) {
        self.name = name; self.found = found
        super.init(nibName: nil, bundle: nil)
        modalPresentationStyle = .fullScreen
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        let store = Store.shared
        view.backgroundColor = .black
        let cancel = UIButton(type: .system)
        cancel.setTitle(store.t("cancel"), for: .normal)
        cancel.setTitleColor(.white, for: .normal)
        cancel.addTarget(self, action: #selector(close), for: .touchUpInside)
        let title = UILabel()
        title.text = store.t("scanTitle")
        title.font = .boldSystemFont(ofSize: 17)
        title.textColor = .white
        title.textAlignment = .center
        message.text = store.t("scanHint").replacingOccurrences(of: "{name}", with: name)
        message.textColor = .white
        message.numberOfLines = 0
        message.textAlignment = .center
        let stack = UIStackView(arrangedSubviews: [cancel, title, message])
        stack.axis = .vertical
        stack.spacing = 12
        stack.alignment = .fill
        cancel.contentHorizontalAlignment = .left
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 8),
        ])
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: configure()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                DispatchQueue.main.async { if granted { self.configure() } else { self.unavailable("scanPermissionDenied") } }
            }
        default: unavailable("scanPermissionDenied")
        }
    }

    private func unavailable(_ key: String) { message.text = Store.shared.t(key) }

    private func configure() {
        guard let device = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { unavailable("scanCameraUnavailable"); return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { unavailable("scanCameraUnavailable"); return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.insertSublayer(layer, at: 0)
        preview = layer
        let session = self.session
        DispatchQueue.global(qos: .userInitiated).async { session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }
    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = self.session
        DispatchQueue.global(qos: .userInitiated).async { session.stopRunning() }
    }
    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let text = objects.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first else { return }
        done = true
        dismiss(animated: true) { self.found(text) }
    }
    @objc private func close() { dismiss(animated: true) }
}
