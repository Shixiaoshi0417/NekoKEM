import UIKit

/// The legacy iOS app (iOS 12.2 to 15): the same Rust bridge, Core, strings
/// and file locations as the iOS 16 app, drawn with UIKit because SwiftUI,
/// Combine and Swift concurrency are not on iOS 12.
///   --demo <page>   fixed example data on one page, for the CI screenshots
///   --self-test     generates keys, encrypts and decrypts a file in a temporary
///                   folder through the bridge, prints the outcome and exits
@main
final class LegacyApp: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    private static var demo: String?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        AppFiles.prepare()
        let arguments = CommandLine.arguments
        if let index = arguments.firstIndex(of: "--demo"), index + 1 < arguments.count {
            LegacyApp.demo = arguments[index + 1]
            Store.shared.startDemo()
        } else if arguments.contains("--self-test") {
            SelfTest.start()
        } else {
            Store.shared.start()
        }
        // iOS 13 and newer open the window in the scene delegate: iOS 27 starts no app without scenes.
        if #available(iOS 13.0, *) { return true }
        let window = UIWindow(frame: UIScreen.main.bounds)
        LegacyApp.show(in: window)
        self.window = window
        return true
    }

    @available(iOS 13.0, *)
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: "Default", sessionRole: session.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }

    /// The tabs in a new window, and the demo page once they are up.
    static func show(in window: UIWindow) {
        let tabs = Tabs()
        window.rootViewController = tabs
        window.makeKeyAndVisible()
        if let page = demo { DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { tabs.showDemo(page) } }
    }
}

@available(iOS 13.0, *)
@objc(NekoKEMSceneDelegate)
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        guard let scene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: scene)
        LegacyApp.show(in: window)
        self.window = window
    }
}

/// Files, Keys, Contacts and Settings, each with its own navigation bar.
final class Tabs: UITabBarController {
    private let files = FilesController()
    private let keys = KeysController()
    private let contacts = ContactsController()
    private let settings = SettingsController()

    override func viewDidLoad() {
        super.viewDidLoad()
        viewControllers = [files, keys, contacts, settings].map { UINavigationController(rootViewController: $0) }
        label()
        NotificationCenter.default.addObserver(self, selector: #selector(label), name: Store.changed, object: nil)
    }

    @objc private func label() {
        let store = Store.shared
        let items: [(String, String, TabIcon)] = [("navFiles", "doc.fill", .file), ("navKeys", "key.fill", .key),
                                                  ("navContacts", "person.2.fill", .people), ("settings", "gearshape.fill", .gear)]
        for (controller, item) in zip(viewControllers ?? [], items) {
            let image: UIImage?
            if #available(iOS 13.0, *) { image = UIImage(systemName: item.1) ?? item.2.image } else { image = item.2.image }
            controller.tabBarItem = UITabBarItem(title: store.t(item.0), image: image, selectedImage: nil)
        }
    }

    func showDemo(_ page: String) {
        func open(_ index: Int, _ push: UIViewController? = nil) {
            selectedIndex = index
            if let push = push, let navigation = viewControllers?[index] as? UINavigationController { navigation.pushViewController(push, animated: false) }
        }
        switch page {
        case "files-empty", "files", "files-busy", "files-done", "files-decrypted": open(0); files.showDemo(page)
        case "recipients":
            open(0); files.showDemo("files")
            Store.shared.selected = ["alice"]
            presentInNavigation(RecipientsController { _ in })
        case "password":
            open(0); files.showDemo("files")
            presentInNavigation(PasswordController(keyPath: Store.shared.signKeyPath, actionTitle: Store.shared.t("encryptAction")) { _, _ in })
        case "keys": open(1)
        case "keys-generate":
            let generate = GenerateController()
            open(1, generate); generate.showDemo()
        case "keys-change-password": open(1, ChangePasswordController())
        case "fingerprint": open(1); presentInNavigation(QrController(fingerprint: Demo.fingerprint(9)))
        case "contacts": open(2)
        case "contact-detail": open(2, ContactController(id: "bob"))
        case "contact-add": open(2); presentInNavigation(AddContactController())
        case "settings": open(3)
        default: break
        }
    }
}

/// Tab icons drawn in code for iOS 12, which has no SF Symbols.
enum TabIcon {
    case file, key, people, gear

    var image: UIImage {
        UIGraphicsImageRenderer(size: CGSize(width: 25, height: 25)).image { _ in
            UIColor.black.setStroke()
            UIColor.black.setFill()
            switch self {
            case .file:
                let page = UIBezierPath()
                page.move(to: CGPoint(x: 6, y: 3)); page.addLine(to: CGPoint(x: 14, y: 3)); page.addLine(to: CGPoint(x: 19, y: 8))
                page.addLine(to: CGPoint(x: 19, y: 22)); page.addLine(to: CGPoint(x: 6, y: 22)); page.close()
                page.lineWidth = 2; page.stroke()
            case .key:
                let ring = UIBezierPath(ovalIn: CGRect(x: 3, y: 8, width: 9, height: 9))
                ring.lineWidth = 2; ring.stroke()
                let blade = UIBezierPath()
                blade.move(to: CGPoint(x: 12, y: 12.5)); blade.addLine(to: CGPoint(x: 22, y: 12.5))
                blade.move(to: CGPoint(x: 19, y: 12.5)); blade.addLine(to: CGPoint(x: 19, y: 16))
                blade.move(to: CGPoint(x: 22, y: 12.5)); blade.addLine(to: CGPoint(x: 22, y: 16))
                blade.lineWidth = 2; blade.stroke()
            case .people:
                UIBezierPath(ovalIn: CGRect(x: 4, y: 4, width: 7, height: 7)).fill()
                UIBezierPath(ovalIn: CGRect(x: 14, y: 4, width: 7, height: 7)).fill()
                UIBezierPath(roundedRect: CGRect(x: 2, y: 13, width: 11, height: 9), cornerRadius: 4).fill()
                UIBezierPath(roundedRect: CGRect(x: 12, y: 13, width: 11, height: 9), cornerRadius: 4).fill()
            case .gear:
                let center = CGPoint(x: 12.5, y: 12.5)
                for index in 0..<8 {
                    let angle = CGFloat(index) * .pi / 4
                    let tooth = UIBezierPath()
                    tooth.move(to: CGPoint(x: center.x + cos(angle) * 6, y: center.y + sin(angle) * 6))
                    tooth.addLine(to: CGPoint(x: center.x + cos(angle) * 10.5, y: center.y + sin(angle) * 10.5))
                    tooth.lineWidth = 3.5; tooth.stroke()
                }
                let ring = UIBezierPath(ovalIn: CGRect(x: 5.5, y: 5.5, width: 14, height: 14))
                ring.lineWidth = 2.5; ring.stroke()
            }
        }.withRenderingMode(.alwaysTemplate)
    }
}
