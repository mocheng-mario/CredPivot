import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  static let isDebugBuild = Bundle.main.bundleIdentifier == "com.credpivot.macos.debug"
  static var dataDirectory: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(isDebugBuild ? ".credpivot-debug" : ".credpivot", isDirectory: true)
  }

  static func keychainService(_ service: String) -> String {
    isDebugBuild ? service + ".debug" : service
  }

  static let launchedForBrowser = ProcessInfo.processInfo.arguments.contains("--credpivot-browser-background")
  static let launchedForTerminal = ProcessInfo.processInfo.arguments.contains("--credpivot-terminal-background")
  private var menuBar: MenuBarController?
  private var platform: CredPivotPlatform?

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    false
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    true
  }

  override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    // 关闭窗口会保留后台 Agent，Dock 重开时需要恢复原来的 Flutter 窗口。
    showMainWindow()
    return false
  }

  override func applicationDidFinishLaunching(_ notification: Notification) {
    guard CredPivotRustFFI.matchesAppBuild else {
      let message = "App 与 Rust 组件的构建配置不一致，请使用对应的 Make 目标重新构建。"
      NSLog("%@", message)
      if !ProcessInfo.processInfo.arguments.contains("--credpivot-startup-check") {
        let alert = NSAlert()
        alert.messageText = message
        alert.runModal()
      }
      NSApp.terminate(nil)
      return
    }
    // 发包时实际验证 dyld/Flutter 可启动，且不启动 Agent、不触碰用户保险库或集成配置。
    if ProcessInfo.processInfo.arguments.contains("--credpivot-startup-check") {
      mainFlutterWindow?.orderOut(nil)
      print("CredPivot startup check passed")
      NSApp.terminate(nil)
      return
    }
    if Self.launchedForBrowser || Self.launchedForTerminal {
      mainFlutterWindow?.orderOut(nil)
      NSApp.setActivationPolicy(.accessory)
    }
    menuBar = MenuBarController(appDelegate: self)
    LifecycleBridge.shared.start()

    if let controller = mainFlutterWindow?.contentViewController as? FlutterViewController {
      ChromeHostInstaller.applyTrustedNativeHostEnv()
      platform = CredPivotPlatform(messenger: controller.engine.binaryMessenger)
      let code = CredPivotRustFFI.start()
      if code == 0 {
        // 只有持有当前构建的 Agent 单写锁的实例才能更新其辅助组件。
        _ = try? SshAskpassLauncher.materializeInstalledBinary()
        _ = try? SshAskpassLauncher.materializeExpectScript()
        _ = try? TerminalConnectLauncher.install()
        TerminalLauncher.purgeTerminalLaunchScripts()
        if !Self.isDebugBuild {
          _ = ChromeHostInstaller.applyPreference()
          ExtensionGateCoordinator.start()
        }
        _ = LoginItemRegistrar.applyPreference()
      }
      if code != 0 {
        NSLog("CredPivot: agent start failed at launch (code \(code))")
      }
    }

    if !Self.launchedForBrowser && !Self.launchedForTerminal {
      showMainWindow()
      let warnings = AppRelauncher.resetWarnings.filter { ProcessInfo.processInfo.arguments.contains("--" + $0) }
      if !warnings.isEmpty, let window = mainFlutterWindow {
        let alert = NSAlert()
        alert.messageText = NativePresentation.tr("localReset.section")
        alert.informativeText = warnings.map { NativePresentation.tr($0) }.joined(separator: "\n")
        alert.beginSheetModal(for: window, completionHandler: nil)
      }
    }
  }

  @objc func showMainWindow() {
    NSApp.setActivationPolicy(.regular)
    NSApp.unhide(nil)
    if let window = mainFlutterWindow {
      if window.isMiniaturized { window.deminiaturize(nil) }
      window.makeKeyAndOrderFront(nil)
    }
    NSApp.activate(ignoringOtherApps: true)
    platform?.notifyAppForeground()
  }

  @objc func lockFromMenu() {
    TouchIdGate.invalidateInFlightAuthentication()
    _ = credpivotAgentRequestJsonString(#"{"type":"lock"}"#)
    CredPivotPlatform.publishVaultLocked()
  }

  @objc func quitApp() {
    NSApp.terminate(nil)
  }

  override func applicationWillTerminate(_ notification: Notification) {
    _ = CredPivotRustFFI.stop()
    ConcealedPasteboard.clearIfOwned()
    super.applicationWillTerminate(notification)
  }
}
