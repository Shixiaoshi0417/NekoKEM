import Foundation
import UIKit
import UniformTypeIdentifiers

/// The system's document picker, opened over the app and awaited.
@MainActor
enum DocumentPicker {
    private static var current: Delegate?

    private final class Delegate: NSObject, UIDocumentPickerDelegate {
        let keep: Bool
        var continuation: CheckedContinuation<String?, Never>?
        init(keep: Bool) { self.keep = keep }
        func finish(_ value: String?) {
            continuation?.resume(returning: value)
            continuation = nil
            DocumentPicker.current = nil
        }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            finish(urls.first.flatMap { AppFiles.adopt($0, keep: keep) })
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { finish(nil) }
    }

    /// The chosen file, copied into the app; nil when the picker was closed.
    static func open(keep: Bool) async -> String? {
        guard current == nil, let presenter = topController() else { return nil }
        return await withCheckedContinuation { continuation in
            let delegate = Delegate(keep: keep)
            delegate.continuation = continuation
            current = delegate
            // A copy: the original stays where it is, and nothing needs the picker's access afterwards.
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
            picker.allowsMultipleSelection = false
            picker.delegate = delegate
            presenter.present(picker, animated: true)
        }
    }

    private static func topController() -> UIViewController? {
        let window = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first { $0.isKeyWindow }
        var controller = window?.rootViewController
        while let presented = controller?.presentedViewController { controller = presented }
        return controller
    }
}
