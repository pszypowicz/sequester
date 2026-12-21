import SwiftUI
import SequesterCore

@main
struct SequesterApp: App {

    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var store = KeyStore()
    @State private var hostNames = HostNameStore()
    @State private var appAuth = AppAuthStore()
    @State private var profiles = ProfileStore()
    @AppStorage("showMenuBarIcon") private var showMenuBarIcon = true

    init() {
        SelftestCLI.runIfRequested()
    }

    var body: some Scene {
        Window("Sequester", id: "main") {
            KeyListView()
                .environment(store)
                .environment(hostNames)
                .environment(appAuth)
                .environment(profiles)
                .onAppear {
                    // Whatever path opened the window, present it like a
                    // regular app: with a menu bar and a Dock icon. The
                    // delegate drops back to accessory on close.
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate(ignoringOtherApps: true)
                }
        }
        .defaultSize(width: 720, height: 440)
        // Launching (e.g. at login) starts only the agent and the menu bar
        // icon. Relaunching while running reopens this window instead.
        .defaultLaunchBehavior(.suppressed)
        .commands { AboutCommands() }

        Window("About Sequester", id: "about") {
            AboutView()
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)

        MenuBarExtra(isInserted: $showMenuBarIcon) {
            MenuContent()
        } label: {
            MenuBarLabel()
        }
    }
}

/// The status item's label view is instantiated at launch - before
/// `applicationDidFinishLaunching`, and even while the icon is hidden
/// (`isInserted` only removes the status item, not the view) - so it is the
/// one place an `openWindow` action exists early enough for the Dock-reopen
/// path to open the settings window cold.
private struct MenuBarLabel: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Label("Sequester", systemImage: "key.fill")
            .onAppear {
                Navigator.shared.openWindow = openWindow
            }
    }
}

/// Points the standard app-menu "About Sequester" at the custom About window,
/// so both About entry points open the same window rather than the app menu
/// falling through to the system about panel.
struct AboutCommands: Commands {
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .appInfo) {
            Button("About Sequester") {
                openWindow(id: "about")
            }
        }
    }
}

/// Dispatches the hidden diagnostic flags before any UI exists, and exits.
enum SelftestCLI {
    static func runIfRequested() {
        let arguments = CommandLine.arguments
        if arguments.contains("--selftest") {
            exit(Selftest.run())
        }
        if arguments.contains("--selftest-provenance") {
            exit(Selftest.provenanceProbe())
        }
        if let index = arguments.firstIndex(of: "--selftest-create-key"),
           index + 1 < arguments.count {
            exit(Selftest.createKey(name: arguments[index + 1]))
        }
        if let index = arguments.firstIndex(of: "--selftest-delete-key"),
           index + 1 < arguments.count {
            exit(Selftest.deleteTestKey(name: arguments[index + 1]))
        }
        if let index = arguments.firstIndex(of: "--selftest-create-profile"),
           index + 1 < arguments.count {
            exit(Selftest.createProfile(name: arguments[index + 1], exportDisabled: false))
        }
        if let index = arguments.firstIndex(of: "--selftest-create-profile-noexport"),
           index + 1 < arguments.count {
            exit(Selftest.createProfile(name: arguments[index + 1], exportDisabled: true))
        }
        if let index = arguments.firstIndex(of: "--selftest-delete-profile"),
           index + 1 < arguments.count {
            exit(Selftest.deleteTestProfile(name: arguments[index + 1]))
        }
    }
}
