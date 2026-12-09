import SwiftUI
import UIKit

/// The iOS app: the same pages, state and Rust bridge as the macOS app
/// (macos/gui/Sources/NekoKEM), shown as tabs.
///   --demo <page>   fixed example data on one page, for the CI screenshots
///   --landscape     with --demo: turns the window to landscape first (iPad)
///   --self-test     generates keys, encrypts and decrypts a file in a temporary
///                   folder through the bridge, prints the outcome and exits
@main
struct NekoKEMApp: App {
    @StateObject private var state: AppState
    private var demo: String?

    init() {
        AppFiles.prepare()
        let state = AppState()
        _state = StateObject(wrappedValue: state)
        let arguments = CommandLine.arguments
        if let index = arguments.firstIndex(of: "--demo"), index + 1 < arguments.count {
            demo = arguments[index + 1]
        } else if arguments.contains("--self-test") {
            SelfTest.start()
        } else {
            state.start()
        }
    }

    var body: some Scene {
        WindowGroup {
            ContentView(state: state)
                // A sheet asked for before the window is up is not presented: the page comes first.
                .task {
                    guard let demo else { return }
                    if CommandLine.arguments.contains("--landscape"),
                       let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene {
                        scene.requestGeometryUpdate(.iOS(interfaceOrientations: .landscapeRight)) { _ in }
                    }
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    state.showDemo(demo)
                }
        }
    }
}
