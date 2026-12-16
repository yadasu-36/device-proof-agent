import AppKit
import CryptoKit
import Security

let home = URL(fileURLWithPath: "/Library/Application Support/Device Proof Agent")
let binary = home.appendingPathComponent("bin/device-proof-agent")
let certificateFile = home.appendingPathComponent("loopback.cer")
let receipt = home.appendingPathComponent("installed-trust.cer")
let previousReceipt = home.appendingPathComponent("previous-trust.cer")
let helper = "/Applications/Device Proof Agent Setup.app/Contents/MacOS/Setup"
let host = "127.0.0.1"
let files = FileManager.default
let policy = SecPolicyCreateSSL(true, host as CFString)

func run(_ arguments: [String]) -> Bool {
    let process = Process()
    process.executableURL = binary
    process.arguments = arguments
    do {
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus == 0
    } catch {
        return false
    }
}

func healthy() -> Bool {
    run(["--config", home.appendingPathComponent("config.json").path, "--check-service", certificateFile.path])
}

func removeTrust(_ record: URL) throws {
    guard files.fileExists(atPath: record.path) else { return }
    let data = try Data(contentsOf: record)
    guard let certificate = SecCertificateCreateWithData(nil, data as CFData) else { throw CocoaError(.fileReadCorruptFile) }
    var settings: CFArray?
    let status = SecTrustSettingsCopyTrustSettings(certificate, .admin, &settings)
    if status == errSecSuccess {
        guard let rules = settings as? [[String: Any]], rules.count == 1,
              rules[0][kSecTrustSettingsPolicyString as String] as? String == host,
              let savedPolicy = rules[0][kSecTrustSettingsPolicy as String],
              CFGetTypeID(savedPolicy as CFTypeRef) == SecPolicyGetTypeID(),
              let saved = SecPolicyCopyProperties(savedPolicy as! SecPolicy) as? [String: Any],
              saved[kSecPolicyOid as String] as? String == kSecPolicyAppleSSL as String,
              SecTrustSettingsRemoveTrustSettings(certificate, .admin) == errSecSuccess
        else { throw CocoaError(.fileWriteNoPermission) }
    } else if status != errSecItemNotFound && status != errSecNoTrustSettings {
        throw CocoaError(.fileReadNoPermission)
    }
    try files.removeItem(at: record)
}

func authorize() throws {
    guard run(["--check-certificate", certificateFile.path]) else { throw CocoaError(.fileReadCorruptFile) }
    let data = try Data(contentsOf: certificateFile)
    guard let certificate = SecCertificateCreateWithData(nil, data as CFData) else { throw CocoaError(.fileReadCorruptFile) }
    var existing: CFArray?
    let status = SecTrustSettingsCopyTrustSettings(certificate, .admin, &existing)
    guard status == errSecItemNotFound || status == errSecNoTrustSettings else { throw CocoaError(.fileWriteNoPermission) }
    let rule: [String: Any] = [
        kSecTrustSettingsPolicy as String: policy,
        kSecTrustSettingsPolicyString as String: host,
        kSecTrustSettingsResult as String: SecTrustSettingsResult.trustRoot.rawValue
    ]
    guard SecTrustSettingsSetTrustSettings(certificate, .admin, [rule] as CFArray) == errSecSuccess
    else { throw CocoaError(.fileWriteNoPermission) }
    do {
        try data.write(to: receipt, options: .atomic)
    } catch {
        SecTrustSettingsRemoveTrustSettings(certificate, .admin)
        throw error
    }
    for _ in 0..<5 {
        if healthy() { return }
        Thread.sleep(forTimeInterval: 1)
    }
    try removeTrust(receipt)
    throw CocoaError(.executableRuntimeMismatch)
}

func alert(_ title: String, _ message: String, confirm: Bool = false) -> Bool {
    let panel = NSAlert()
    panel.messageText = title
    panel.informativeText = message
    panel.addButton(withTitle: confirm ? "继续配置" : "好")
    if confirm { panel.addButton(withTitle: "稍后") }
    NSApp.activate(ignoringOtherApps: true)
    return panel.runModal() == .alertFirstButtonReturn
}

if geteuid() == 0 {
    do {
        switch CommandLine.arguments.last {
        case "--authorize": try authorize()
        case "--remove": try removeTrust(receipt)
        case "--retire": try removeTrust(previousReceipt)
        default: exit(1)
        }
        exit(0)
    } catch {
        exit(1)
    }
}

let application = NSApplication.shared
application.setActivationPolicy(.regular)
if !healthy() {
    guard run(["--check-certificate", certificateFile.path]),
          let bytes = try? Data(contentsOf: certificateFile) else {
        _ = alert("无法验证本机证书", "请联系管理员修复安全组件。")
        exit(1)
    }
    let fingerprint = SHA256.hash(data: bytes).map { String(format: "%02X", $0) }.joined()
    guard alert("允许浏览器连接本机安全组件", "组件将在开机时自动运行。授权仅用于本机 127.0.0.1 的 HTTPS 服务，需要管理员确认。\n\nSHA-256\n\(fingerprint)", confirm: true) else { exit(2) }
    var issue: NSDictionary?
    let script = NSAppleScript(source: "do shell script \"'\(helper)' --authorize\" with administrator privileges")
    script?.executeAndReturnError(&issue)
    if issue?["NSAppleScriptErrorNumber"] as? Int == -128 { exit(2) }
    guard issue == nil, healthy() else {
        _ = alert("安全组件未就绪", "请检查系统证书授权、站点配置和本机服务，或联系管理员。")
        exit(1)
    }
}
if !CommandLine.arguments.contains("--install") {
    _ = alert("安全组件已就绪", "请返回浏览器，点击登录页中的“刷新”。")
}
