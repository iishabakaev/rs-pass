// One native-messaging exchange with rs-pass-native-host (`--safari`): the same frames Chrome
// and Firefox use (4-byte native-endian length + UTF-8 JSON), so the Rust host does the
// desktop handshake and pairing token checks for Safari too.

import Foundation

enum NativeHost {
    /// The host's reply to `message`, or `nil` if it could not run (the extension then
    /// reports `desktop_not_running`).
    static func call(_ message: Any?) -> Any? {
        guard let message, JSONSerialization.isValidJSONObject(message),
            let request = try? JSONSerialization.data(withJSONObject: message),
            let executable = Bundle.main.url(forAuxiliaryExecutable: "rs-pass-native-host")
        else { return nil }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["--safari"]
        // Inside the sandbox HOME is the extension's container; the desktop's data dir is in
        // the real home (the entitlement's temporary exception).
        var env = ProcessInfo.processInfo.environment
        env["RS_PASS_DATA_DIR"] = realHome() + "/Library/Application Support/rs-pass"
        process.environment = env
        let input = Pipe()
        let output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            var length = UInt32(request.count).littleEndian
            input.fileHandleForWriting.write(Data(bytes: &length, count: 4))
            input.fileHandleForWriting.write(request)
            try input.fileHandleForWriting.close()
        } catch {
            return nil
        }
        let reply = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return decode(reply)
    }

    private static func decode(_ data: Data) -> Any? {
        guard data.count >= 4 else { return nil }
        let length = data.prefix(4).withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
        let body = data.dropFirst(4)
        guard body.count == Int(length) else { return nil }
        return try? JSONSerialization.jsonObject(with: body)
    }

    private static func realHome() -> String {
        if let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir {
            return String(cString: dir)
        }
        return NSHomeDirectory()
    }
}
