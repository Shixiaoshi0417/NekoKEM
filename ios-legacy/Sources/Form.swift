import CoreImage
import UIKit

/// One row of a grouped list. Every page is a list of these, rebuilt from its
/// state whenever something changes, so the pages stay small and alike.
enum Row {
    enum Style { case normal, prominent, destructive }

    /// A title with its value on the right.
    case info(String, String)
    /// A title with a second line under it.
    case subtitle(String, String, UIColor? = nil)
    /// Opens something: title, current value under it, a chevron.
    case action(String, String, enabled: Bool, () -> Void)
    /// A tinted button row.
    case button(String, Style, enabled: Bool, () -> Void)
    case toggle(String, Bool, enabled: Bool, (Bool) -> Void)
    /// A text field; `secure` hides what is typed.
    case field(String, secure: Bool, text: String, enabled: Bool, (String) -> Void)
    /// Wrapped text, in the given colour and font.
    case text(String, UIColor?, UIFont?)
    /// A bar, or a spinner when the size is not known yet.
    case progress(String, Float?)
    case image(UIImage, CGFloat)
    /// Several lines of pasted key text.
    case textView(String, enabled: Bool, (String) -> Void)
    /// A choice between two or three options.
    case segments([String], Int, enabled: Bool, (Int) -> Void)
}

struct FormSection {
    var header: String?
    var footer: String?
    var footerColor: UIColor?
    var rows: [Row]
    init(_ header: String, footer: String? = nil, footerColor: UIColor? = nil, _ rows: [Row]) {
        self.header = header; self.footer = footer; self.footerColor = footerColor; self.rows = rows
    }
    init(footer: String? = nil, footerColor: UIColor? = nil, _ rows: [Row]) {
        self.footer = footer; self.footerColor = footerColor; self.rows = rows
    }
}

/// A grouped list drawn from `build()`. Subclasses keep their own state and
/// call `reload()` after each change.
class FormController: UITableViewController, UITextViewDelegate {
    private(set) var sections: [FormSection] = []
    var store: Store { Store.shared }

    init() { super.init(style: .grouped) }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    func build() -> [FormSection] { [] }
    func reload() {
        sections = build().filter { !$0.rows.isEmpty || $0.footer != nil }
        if isViewLoaded { tableView.reloadData() }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.estimatedRowHeight = 48
        tableView.rowHeight = UITableView.automaticDimension
        tableView.keyboardDismissMode = .onDrag
        NotificationCenter.default.addObserver(self, selector: #selector(storeChanged), name: Store.changed, object: nil)
        reload()
    }
    @objc func storeChanged() { reload() }

    override func numberOfSections(in tableView: UITableView) -> Int { sections.count }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { sections[section].rows.count }
    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? { sections[section].header }
    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? { sections[section].footer }
    override func tableView(_ tableView: UITableView, willDisplayFooterView view: UIView, forSection section: Int) {
        if let color = sections[section].footerColor, let footer = view as? UITableViewHeaderFooterView { footer.textLabel?.textColor = color }
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let row = sections[indexPath.section].rows[indexPath.row]
        let cell: UITableViewCell
        switch row {
        case .info(let title, let detail):
            cell = UITableViewCell(style: .value1, reuseIdentifier: nil)
            cell.textLabel?.text = title
            cell.detailTextLabel?.text = detail
            cell.detailTextLabel?.lineBreakMode = .byTruncatingMiddle
            cell.selectionStyle = .none
        case .subtitle(let title, let detail, let color):
            cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
            cell.textLabel?.text = title
            cell.textLabel?.numberOfLines = 0
            cell.textLabel?.textColor = color ?? Palette.primary
            cell.detailTextLabel?.text = detail.isEmpty ? nil : detail
            cell.detailTextLabel?.numberOfLines = 2
            cell.detailTextLabel?.lineBreakMode = .byTruncatingMiddle
            cell.detailTextLabel?.textColor = Palette.secondary
            cell.selectionStyle = .none
        case .action(let title, let detail, let enabled, _):
            cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
            cell.textLabel?.text = title
            cell.detailTextLabel?.text = detail.isEmpty ? nil : detail
            cell.detailTextLabel?.lineBreakMode = .byTruncatingMiddle
            cell.detailTextLabel?.textColor = Palette.secondary
            cell.accessoryType = .disclosureIndicator
            enable(cell, enabled)
        case .button(let title, let style, let enabled, _):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            cell.textLabel?.text = title
            cell.textLabel?.numberOfLines = 0
            switch style {
            case .normal: cell.textLabel?.textColor = view.tintColor
            case .prominent:
                cell.textLabel?.textColor = view.tintColor
                cell.textLabel?.font = .boldSystemFont(ofSize: UIFont.labelFontSize)
            case .destructive: cell.textLabel?.textColor = Palette.danger
            }
            enable(cell, enabled)
        case .toggle(let title, let on, let enabled, let handler):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            cell.textLabel?.text = title
            cell.textLabel?.numberOfLines = 0
            let toggle = ActionSwitch()
            toggle.isOn = on
            toggle.isEnabled = enabled
            toggle.handler = handler
            cell.accessoryView = toggle
            cell.selectionStyle = .none
            if !enabled { cell.textLabel?.textColor = Palette.secondary }
        case .field(let placeholder, let secure, let text, let enabled, let handler):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            let field = ActionField()
            field.placeholder = placeholder
            field.text = text
            field.isSecureTextEntry = secure
            field.isEnabled = enabled
            field.autocorrectionType = .no
            field.autocapitalizationType = .none
            field.clearButtonMode = .whileEditing
            field.accessibilityLabel = placeholder
            if secure { field.textContentType = .password }
            field.handler = handler
            place(field, in: cell, height: 44)
            cell.selectionStyle = .none
        case .text(let text, let color, let font):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            cell.textLabel?.text = text
            cell.textLabel?.numberOfLines = 0
            cell.textLabel?.textColor = color ?? Palette.primary
            if let font = font { cell.textLabel?.font = font }
            cell.selectionStyle = .none
        case .progress(let title, let fraction):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            let label = UILabel()
            label.text = fraction.map { "\(title)  \(Int($0 * 100))%" } ?? title
            let stack = UIStackView(arrangedSubviews: [label])
            stack.axis = .vertical
            stack.spacing = 8
            if let fraction = fraction {
                let bar = UIProgressView(progressViewStyle: .default)
                bar.progress = fraction
                stack.addArrangedSubview(bar)
            } else {
                let spinner = UIActivityIndicatorView(style: .gray)
                spinner.startAnimating()
                cell.accessoryView = spinner
            }
            place(stack, in: cell, height: nil)
            cell.selectionStyle = .none
        case .image(let image, let side):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            let holder = UIView()
            let imageView = UIImageView(image: image)
            imageView.layer.magnificationFilter = .nearest
            imageView.backgroundColor = .white
            imageView.contentMode = .scaleAspectFit
            imageView.translatesAutoresizingMaskIntoConstraints = false
            holder.addSubview(imageView)
            NSLayoutConstraint.activate([
                imageView.widthAnchor.constraint(equalToConstant: side), imageView.heightAnchor.constraint(equalToConstant: side),
                imageView.centerXAnchor.constraint(equalTo: holder.centerXAnchor),
                imageView.topAnchor.constraint(equalTo: holder.topAnchor, constant: 8),
                imageView.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -8),
            ])
            place(holder, in: cell, height: nil)
            cell.selectionStyle = .none
        case .textView(let text, let enabled, let handler):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            let box = ActionTextView()
            box.text = text
            box.font = Palette.mono(14)
            box.isEditable = enabled
            box.autocorrectionType = .no
            box.autocapitalizationType = .none
            box.backgroundColor = .clear
            box.handler = handler
            box.delegate = self
            place(box, in: cell, height: 120)
            cell.selectionStyle = .none
        case .segments(let titles, let index, let enabled, let handler):
            cell = UITableViewCell(style: .default, reuseIdentifier: nil)
            let control = ActionSegments(items: titles)
            control.selectedSegmentIndex = index
            control.isEnabled = enabled
            control.handler = handler
            place(control, in: cell, height: nil)
            cell.selectionStyle = .none
        }
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        switch sections[indexPath.section].rows[indexPath.row] {
        case .action(_, _, let enabled, let handler) where enabled: handler()
        case .button(_, _, let enabled, let handler) where enabled: handler()
        default: break
        }
    }

    func textViewDidChange(_ textView: UITextView) { (textView as? ActionTextView)?.handler?(textView.text) }

    private func enable(_ cell: UITableViewCell, _ enabled: Bool) {
        cell.isUserInteractionEnabled = enabled
        cell.textLabel?.isEnabled = enabled
        cell.detailTextLabel?.isEnabled = enabled
    }

    private func place(_ content: UIView, in cell: UITableViewCell, height: CGFloat?) {
        content.translatesAutoresizingMaskIntoConstraints = false
        cell.contentView.addSubview(content)
        let margins = cell.contentView.layoutMarginsGuide
        var constraints = [
            content.leadingAnchor.constraint(equalTo: margins.leadingAnchor),
            content.trailingAnchor.constraint(equalTo: margins.trailingAnchor),
            content.topAnchor.constraint(equalTo: margins.topAnchor),
            content.bottomAnchor.constraint(equalTo: margins.bottomAnchor),
        ]
        if let height = height {
            let fixed = content.heightAnchor.constraint(equalToConstant: height)
            fixed.priority = .init(999)
            constraints.append(fixed)
        }
        NSLayoutConstraint.activate(constraints)
    }

    // MARK: Shared prompts

    func alert(_ title: String, _ message: String? = nil) {
        let controller = UIAlertController(title: title, message: message, preferredStyle: .alert)
        controller.addAction(UIAlertAction(title: store.t("close"), style: .cancel))
        present(controller, animated: true)
    }

    /// The system share sheet for one file or a piece of text.
    func share(_ item: Any, from indexPath: IndexPath? = nil) {
        let controller = UIActivityViewController(activityItems: [item], applicationActivities: nil)
        if let popover = controller.popoverPresentationController {
            popover.sourceView = view
            popover.sourceRect = CGRect(x: view.bounds.midX, y: view.bounds.midY, width: 1, height: 1)
            popover.permittedArrowDirections = []
        }
        present(controller, animated: true)
    }
}

final class ActionSwitch: UISwitch {
    var handler: ((Bool) -> Void)?
    override init(frame: CGRect) { super.init(frame: frame); addTarget(self, action: #selector(changed), for: .valueChanged) }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }
    @objc private func changed() { handler?(isOn) }
}

final class ActionField: UITextField {
    var handler: ((String) -> Void)?
    override init(frame: CGRect) { super.init(frame: frame); addTarget(self, action: #selector(changed), for: .editingChanged) }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }
    @objc private func changed() { handler?(text ?? "") }
}

final class ActionTextView: UITextView {
    var handler: ((String) -> Void)?
}

final class ActionSegments: UISegmentedControl {
    var handler: ((Int) -> Void)?
    override init(items: [Any]?) { super.init(items: items); addTarget(self, action: #selector(changed), for: .valueChanged) }
    override init(frame: CGRect) { super.init(frame: frame) }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }
    @objc private func changed() { handler?(selectedSegmentIndex) }
}

/// The fingerprint QR code Android and the desktop apps show and scan:
/// NEKOKEM-FP1: and the 64 hexadecimal digits, black on white.
enum FingerprintCode {
    static func isFingerprint(_ value: String) -> Bool {
        let parts = value.split(separator: ":", omittingEmptySubsequences: false)
        return parts.count == 32 && parts.allSatisfy { $0.count == 2 && $0.allSatisfy { "0123456789ABCDEF".contains($0) } }
    }
    static func image(_ fingerprint: String) -> UIImage? {
        guard isFingerprint(fingerprint), let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(("NEKOKEM-FP1:" + fingerprint.replacingOccurrences(of: ":", with: "")).utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: image)
    }
    /// What a scanned code says about a contact's saved fingerprint.
    enum Outcome { case match, mismatch(String), invalid }
    static func check(_ text: String, _ fingerprint: String) -> Outcome {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = "NEKOKEM-FP1:"
        guard value.hasPrefix(prefix) else { return .invalid }
        let digits = Array(value.dropFirst(prefix.count))
        guard digits.count == 64, digits.allSatisfy({ "0123456789ABCDEF".contains($0) }) else { return .invalid }
        let scanned = stride(from: 0, to: 64, by: 2).map { String(digits[$0..<$0 + 2]) }.joined(separator: ":")
        return isFingerprint(fingerprint) && scanned == fingerprint.uppercased() ? .match : .mismatch(scanned)
    }
    /// The fingerprint in groups of four digits, four groups a line, as Android shows it.
    static func grid(_ fingerprint: String) -> String {
        let digits = Array(fingerprint.replacingOccurrences(of: ":", with: ""))
        let groups = stride(from: 0, to: digits.count, by: 4).map { String(digits[$0..<min($0 + 4, digits.count)]) }
        return stride(from: 0, to: groups.count, by: 4).map { groups[$0..<min($0 + 4, groups.count)].joined(separator: " ") }.joined(separator: "\n")
    }
    static func short(_ fingerprint: String) -> String {
        let digits = Array(fingerprint.replacingOccurrences(of: ":", with: ""))
        let groups = stride(from: 0, to: digits.count, by: 4).map { String(digits[$0..<min($0 + 4, digits.count)]) }
        guard groups.count > 3 else { return groups.joined(separator: " ") }
        return groups.prefix(2).joined(separator: " ") + " … " + groups[groups.count - 1]
    }
}
