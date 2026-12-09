import Foundation
import UIKit

/// The legacy app's shared state: the settings, the user's own keys and the
/// saved contacts. It lives on the main thread; every native call runs on a
/// background queue and reports back on the main thread. Pages listen for
/// `Store.changed` and redraw.
final class Store {
    static let shared = Store()
    static let changed = Notification.Name("NekoKEMLegacyStoreChanged")

    private(set) var language = "en"
    private(set) var selectedLanguage = "system"
    private(set) var version = ""
    private(set) var loaded = false
    private(set) var startFailure: String?
    private var stored = DesktopPreferences()
    /// Saves run one after another, so the last change is the one kept.
    private let saves = DispatchQueue(label: "NekoKEM preferences")
    /// The user's own encrypted private key: it signs and, unless another is chosen, decrypts.
    var signKeyPath: String { stored.signKeyPath }
    var ownPublicKey: String { stored.publicKeyPath }
    var requireSignature: Bool { stored.requireSignature }
    var recordName: Bool { stored.recordName }
    /// Never saved: every launch signs again.
    private(set) var unsigned = false
    private(set) var contacts: [Contact] = []
    private(set) var unreadable = 0
    private(set) var contactsFailure: String?
    /// Contacts chosen on the Contacts tab, offered ticked by the next encryption.
    var selected: [String] = []
    /// Fixed example data for the CI screenshots; nothing is read or written.
    private(set) var demo = false

    func t(_ key: String) -> String { Strings.get(key, language) }
    func label(_ contact: Contact) -> String { !contact.note.isEmpty ? contact.note : (!contact.name.isEmpty ? contact.name : t("pastedKey")) }
    func code(_ error: Error) -> String {
        guard let failure = error as? BridgeFailure, Strings.has(failure.code) else { return "internal" }
        return failure.code
    }
    func notify() { NotificationCenter.default.post(name: Store.changed, object: self) }

    /// Runs a blocking native call off the main thread and hands its result back on it.
    func native<T>(_ work: @escaping () throws -> T, done: @escaping (Result<T, Error>) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try work() }
            DispatchQueue.main.async { done(result) }
        }
    }

    func start() {
        native({ () -> ((language: String, selection: String, version: String), DesktopPreferences?) in
            (try Backend.settings(), try? Backend.desktopPreferences())
        }) { result in
            switch result {
            case .success(let (settings, saved)):
                self.language = settings.language; self.selectedLanguage = settings.selection; self.version = settings.version
                if var saved = saved {
                    // The app's container moves with each install; the keys moved with it.
                    saved.signKeyPath = AppFiles.relocated(saved.signKeyPath)
                    saved.publicKeyPath = AppFiles.relocated(saved.publicKeyPath)
                    self.stored = saved
                }
                self.loaded = true
                if ProcessInfo.processInfo.environment["NEKOKEM_NATIVE_STARTUP_EVIDENCE"] == "1" {
                    print("NekoKEM native startup: settings-ready"); fflush(stdout)
                }
                self.refreshContacts()
            case .failure(let error):
                self.startFailure = self.code(error)
            }
            self.notify()
        }
    }

    private func storePreferences() {
        notify()
        guard !demo else { return }
        let value = stored
        saves.async { try? Backend.save(value) }
    }

    func setSignKey(_ path: String) { stored.signKeyPath = path; storePreferences() }
    func setOwnPublicKey(_ path: String) { stored.publicKeyPath = path; storePreferences() }
    func setOwnKeys(publicKey: String, privateKey: String) { stored.publicKeyPath = publicKey; stored.signKeyPath = privateKey; storePreferences() }
    func setRequireSignature(_ value: Bool) { stored.requireSignature = value; storePreferences() }
    func setRecordName(_ value: Bool) { stored.recordName = value; storePreferences() }
    func setUnsigned(_ value: Bool) { unsigned = value; notify() }

    func changeLanguage(_ tag: String) {
        selectedLanguage = tag
        notify()
        guard !demo else { return }
        native({ try Backend.setLanguage(tag) }) { result in
            if case .success(let language) = result { self.language = language }
            self.notify()
        }
    }

    func refreshContacts(_ done: (() -> Void)? = nil) {
        if demo { done?(); return }
        native({ try Backend.contacts() }) { result in
            switch result {
            case .success(let list):
                self.contacts = list.contacts; self.unreadable = list.unreadable; self.contactsFailure = nil
            case .failure(let error):
                self.contacts = []; self.unreadable = 0; self.contactsFailure = self.code(error)
            }
            // A selected contact that disappeared is deselected, never replaced.
            self.selected = self.selected.filter { id in self.contacts.contains { $0.id == id } }
            self.notify()
            done?()
        }
    }

    /// Contacts in list order: pinned first, as on Android.
    var sortedContacts: [Contact] { contacts.filter { $0.pinned } + contacts.filter { !$0.pinned } }

    func contact(_ id: String) -> Contact? { contacts.first { $0.id == id } }

    /// One change to a saved contact; the list is read again afterwards.
    func changeContact(_ work: @escaping () throws -> Void, done: @escaping (String?) -> Void) {
        if demo { done(nil); return }
        native(work) { result in
            var failure: String?
            if case .failure(let error) = result { failure = self.code(error) }
            self.refreshContacts { done(failure) }
        }
    }

    // MARK: Screenshots

    func startDemo() {
        demo = true
        loaded = true
        version = ProcessInfo.processInfo.environment["NEKOKEM_DEMO_VERSION"] ?? "6.1.0"
        if let saved = try? Backend.settings() { language = saved.language; selectedLanguage = saved.selection; version = saved.version }
        stored.signKeyPath = AppFiles.keyPath("private.key.enc")
        stored.publicKeyPath = AppFiles.keyPath("public.key")
        stored.recordName = true
        contacts = [
            Contact(id: "alice", fingerprint: Demo.fingerprint(1), name: "alice.pub", note: "Alice", pinned: true, verified: true),
            Contact(id: "bob", fingerprint: Demo.fingerprint(2), name: "bob.pub", note: "Bob"),
            Contact(id: "carol", fingerprint: Demo.fingerprint(3), name: "carol.pub", note: "", verified: true),
        ]
        notify()
    }
}

enum Demo {
    static func fingerprint(_ seed: Int) -> String {
        (0..<32).map { String(format: "%02X", ($0 &* 37 &+ seed &* 91) & 0xff) }.joined(separator: ":")
    }
}

/// Text colours that follow the system appearance on iOS 13 and newer.
enum Palette {
    static var primary: UIColor { if #available(iOS 13.0, *) { return .label } else { return .black } }
    static var secondary: UIColor { if #available(iOS 13.0, *) { return .secondaryLabel } else { return .gray } }
    static var background: UIColor { if #available(iOS 13.0, *) { return .systemBackground } else { return .white } }
    static let danger = UIColor.systemRed
    static func mono(_ size: CGFloat) -> UIFont { UIFont(name: "Menlo-Regular", size: size) ?? .systemFont(ofSize: size) }
}

func fileName(_ path: String) -> String { (path as NSString).lastPathComponent }
