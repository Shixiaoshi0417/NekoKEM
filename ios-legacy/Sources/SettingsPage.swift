import UIKit

final class SettingsController: FormController {
    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("settings")
    }
    override func storeChanged() {
        title = store.t("settings")
        super.storeChanged()
    }

    override func build() -> [FormSection] {
        let editable = store.loaded
        let choice = Strings.choices.first { $0.tag == store.selectedLanguage }
        let language = store.selectedLanguage == "system" ? store.t("system") : (choice?.name ?? store.selectedLanguage)
        return [
            FormSection(store.t("settingsGeneral"), [
                .action(store.t("language"), language, enabled: editable) { [weak self] in
                    self?.navigationController?.pushViewController(LanguageController(), animated: true)
                },
            ]),
            FormSection(store.t("settingsSigning"), footer: store.unsigned ? store.t("unsignedWarning") : nil, footerColor: Palette.danger, [
                .toggle(store.t("unsignedSetting"), store.unsigned, enabled: editable) { [weak self] value in self?.toggleUnsigned(value) },
                // Unsigned files never record a name, so the switch waits for signing.
                .toggle(store.t("recordName"), store.recordName, enabled: editable && !store.unsigned) { [weak self] in self?.store.setRecordName($0) },
                .toggle(store.t("requireSignature"), store.requireSignature, enabled: editable) { [weak self] in self?.store.setRequireSignature($0) },
            ]),
            // iOS 12 cannot ask GitHub for releases in the background: the release page opens instead.
            FormSection(store.t("settingsUpdates"), [
                .info("NekoKEM", store.version.isEmpty ? "" : "v" + store.version),
                .button(store.t("openRelease"), .normal, enabled: true) {
                    if let url = URL(string: "https://github.com/Shixiaoshi0417/NekoKEM/releases/latest") { UIApplication.shared.open(url) }
                },
            ]),
        ]
    }

    /// Turning off signing needs an explicit, red-marked confirmation.
    private func toggleUnsigned(_ value: Bool) {
        if !value { store.setUnsigned(false); return }
        let controller = UIAlertController(title: store.t("unsignedConfirmTitle"), message: store.t("unsignedConfirmText"), preferredStyle: .alert)
        controller.addAction(UIAlertAction(title: store.t("unsignedConfirm"), style: .destructive) { [weak self] _ in self?.store.setUnsigned(true) })
        controller.addAction(UIAlertAction(title: store.t("cancel"), style: .cancel) { [weak self] _ in self?.reload() })
        present(controller, animated: true)
    }
}

/// "Follow system", then each language in its own name.
final class LanguageController: FormController {
    override func viewDidLoad() {
        super.viewDidLoad()
        title = store.t("language")
    }
    override func build() -> [FormSection] {
        [FormSection(Strings.choices.map { choice in
            let name = choice.tag == "system" ? store.t("system") : choice.name
            return .button((choice.tag == store.selectedLanguage ? "✓ " : "") + name, .normal, enabled: true) { [weak self] in
                self?.store.changeLanguage(choice.tag)
            }
        })]
    }
}
