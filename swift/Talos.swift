import CTalos
import Foundation

public struct TalosResult {
    public let fields: [String: String]
    public subscript(_ key: String) -> String { fields[key] ?? "" }
    public var ok: Bool { fields["error"] == "" }
    public func flag(_ key: String) -> Bool { ok && self[key] == "true" }
    public var valid: Bool { flag("valid") }
}

public struct TalosClient {
    private let server, token, anchor, version, stateDir: String
    public init(_ server: String, _ token: String, _ anchor: String, _ version: String, _ stateDir: String = "") {
        self.server = server
        self.token = token
        self.anchor = anchor
        self.version = version
        self.stateDir = stateDir
    }

    private func call(_ method: String, _ argument: String = "", _ target: String = "") -> TalosResult {
        if [server, token, anchor, version, stateDir, argument, target].contains(where: { $0.utf8.contains(0) }) {
            return TalosResult(fields: ["error": "embedded_nul"])
        }
        guard let raw = talos_call_v1(method, server, token, anchor, version, stateDir, argument, target) else {
            return TalosResult(fields: ["error": "no_result"])
        }
        defer { talos_free_v1(raw) }
        var values: [String: String] = [:]
        for key in ["error", "status", "code", "decision", "valid", "offline", "activated", "features",
                    "expires", "grace_until", "available", "targets", "version", "sequence", "mandatory", "downloaded", "sha256"] {
            values[key] = String(cString: talos_read_v1(raw, key))
        }
        return TalosResult(fields: values)
    }

    public func status() -> TalosResult { call("status") }
    public func activate(_ key: String) -> TalosResult { call("activate", key) }
    public func validate() -> TalosResult { call("validate") }
    public func deactivate() -> TalosResult { call("deactivate") }
    public func heartbeat() -> TalosResult { call("heartbeat") }
    public func check(isPublic: Bool = false) -> TalosResult { call(isPublic ? "public_check" : "check") }
    public func download(_ path: String, target: String, isPublic: Bool = false) -> TalosResult {
        call(isPublic ? "public_download" : "download", path, target)
    }
}
