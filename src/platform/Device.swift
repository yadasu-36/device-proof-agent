import CoreFoundation
import CryptoKit
import Foundation
import IOKit

private typealias DeviceKey = SecureEnclave.P256.Signing.PrivateKey

private func cryptoErrorCode(_ error: Error) -> Int {
    if let error = error as? CryptoKitError {
        switch error {
        case .authenticationFailure:
            return -2
        case let .underlyingCoreCryptoError(error):
            return Int(error)
        default:
            return -3
        }
    }
    return -4
}

private func writeData(_ data: Data, _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    guard data.count <= capacity else { return 0 }
    data.copyBytes(to: output, count: data.count)
    return data.count
}

@_cdecl("dpa_create_key")
public func createKey(_ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    guard SecureEnclave.isAvailable, let key = try? DeviceKey() else { return 0 }
    return writeData(key.dataRepresentation, output, capacity)
}

@_cdecl("dpa_use_key")
public func useKey(_ wrapped: UnsafePointer<UInt8>, _ count: Int,
                   _ message: UnsafePointer<UInt8>?, _ messageLength: Int,
                   _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    guard let key = try? DeviceKey(dataRepresentation: Data(bytes: wrapped, count: count)) else { return 0 }
    guard let message else { return writeData(key.publicKey.x963Representation, output, capacity) }
    let input = Data(bytes: message, count: messageLength)
    guard let signature = try? key.signature(for: input) else { return 0 }
    return writeData(signature.derRepresentation, output, capacity)
}

@_cdecl("dpa_use_key_diagnostic")
public func useKeyDiagnostic(_ wrapped: UnsafePointer<UInt8>, _ count: Int,
                             _ message: UnsafePointer<UInt8>?, _ messageLength: Int,
                             _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    do {
        let key = try DeviceKey(dataRepresentation: Data(bytes: wrapped, count: count))
        if let message {
            let input = Data(bytes: message, count: messageLength)
            return writeData(try key.signature(for: input).derRepresentation, output, capacity)
        }
        return writeData(key.publicKey.x963Representation, output, capacity)
    } catch {
        return cryptoErrorCode(error)
    }
}

private func property(_ service: io_object_t, _ name: String) -> AnyObject? {
    IORegistryEntryCreateCFProperty(service, name as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
}

private func networkAdapters() -> [[String: String]] {
    var iterator: io_iterator_t = 0
    guard IOServiceGetMatchingServices(0, IOServiceMatching("IOEthernetInterface"), &iterator) == KERN_SUCCESS else { return [] }
    defer { IOObjectRelease(iterator) }
    var records = [[String: String]]()
    while true {
        let service = IOIteratorNext(iterator)
        if service == 0 { break }
        defer { IOObjectRelease(service) }
        var controller: io_registry_entry_t = 0
        guard property(service, "IOBuiltin") as? Bool == true,
              let name = property(service, "BSD Name") as? String,
              IORegistryEntryGetParentEntry(service, kIOServicePlane, &controller) == KERN_SUCCESS else { continue }
        defer { IOObjectRelease(controller) }
        guard IOObjectConformsTo(controller, "IOEthernetController") != 0,
              let address = property(controller, "IOMACAddress") as? Data,
              address.count == 6, address[0] & 3 == 0, address.contains(where: { $0 != 0 }) else { continue }
        records.append(["address": address.map { String(format: "%02X", $0) }.joined(separator: ":"),
                        "interfaceName": name, "addressKind": "permanent", "source": "IOKit.IOMACAddress"])
    }
    return records.sorted { $0["interfaceName", default: ""] < $1["interfaceName", default: ""] }
}

@_cdecl("dpa_snapshot")
public func snapshot(_ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    autoreleasepool {
        let platform = IOServiceGetMatchingService(0, IOServiceMatching("IOPlatformExpertDevice"))
        guard platform != 0 else { return 0 }
        defer { IOObjectRelease(platform) }
        var result: [String: Any] = ["platform": "macos", "capturedAt": UInt64(Date().timeIntervalSince1970),
                                     "macAddresses": networkAdapters()]
        result["platformUuid"] = property(platform, "IOPlatformUUID") as? String
        result["serialNumber"] = property(platform, "IOPlatformSerialNumber") as? String
        guard let encoded = try? JSONSerialization.data(withJSONObject: result) else { return 0 }
        return writeData(encoded, output, capacity)
    }
}

@_cdecl("dpa_confirm")
public func confirm(_ text: UnsafePointer<CChar>, _ seconds: UInt32) -> Int32 {
    var response: CFOptionFlags = 0
    let status = CFUserNotificationDisplayAlert(Double(seconds), 2, nil, nil, nil,
        "Device Proof Agent" as CFString, String(cString: text) as CFString,
        "取消" as CFString, "确认" as CFString, nil, &response)
    guard status == 0 else { return -1 }
    return response == kCFUserNotificationAlternateResponse ? 1 : 0
}
