import Foundation
import CryptoKit
import CommonCrypto

public enum BeeFetchError: Error, Equatable, LocalizedError {
    case sessionRejected(Int)
    case recoveryNotFound
    case wrongPassphrase
    case credentialsRejected(Int)
    case unreadableResponse
    case wrongDevice
    case server(String, Int)
    case secureKeyFailed([String])
    case network(String)

    public var errorDescription: String? {
        switch self {
        case .sessionRejected(let status):
            return "Bee did not accept the normal mobile session token (HTTP \(status))."
        case .recoveryNotFound:
            return "Bee returned no recovery data for this account."
        case .wrongPassphrase:
            return "The recovery passphrase did not unlock Bee's recovery data."
        case .credentialsRejected(let status):
            return "Bee rejected the account proof and secret (HTTP \(status))."
        case .unreadableResponse:
            return "Bee's reply did not contain a 108-byte key token."
        case .wrongDevice:
            return "Bee returned a key token for a different device."
        case .server(let operation, let status):
            return "Bee's \(operation) returned HTTP \(status)."
        case .secureKeyFailed(let attempts):
            return attempts.joined(separator: "\n")
        case .network(let detail):
            return "Bee could not be reached (\(detail))."
        }
    }
}

public struct BeeAccountAuth: Sendable {
    public static let authHost = "auth.beeai-services.com"
    public static let fallbackAPIHosts = ["api-3.ce-beeai-services.com", authHost]
    private static let recoveryPaths = [
        "/encryption/recovery", "/encryption/recovery-blob",
        "/users/me/recovery", "/encryption/recovery-key"
    ]

    private let session: URLSession
    private let overallTimeout: TimeInterval

    /// The app supplies a session that trusts Bee's private CA and rejects redirects.
    public init(session: URLSession, overallTimeout: TimeInterval = 60) {
        self.session = session
        self.overallTimeout = overallTimeout
    }

    public static func isBeeHost(_ host: String) -> Bool {
        let host = host.lowercased()
        if host == authHost { return true }
        return [".ce-beeai-services.com", ".ce.bee.amazon.dev"].contains {
            host.count > $0.count && host.hasSuffix($0)
        }
    }

    public static func apiHost(fromEndpoint raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !value.lowercased().hasPrefix("http") { value = "https://" + value }
        guard let components = URLComponents(string: value),
              components.scheme == "https",
              let host = components.host?.lowercased(),
              components.port == nil || components.port == 443,
              isBeeHost(host) else { return nil }
        return host
    }

    public func fetchKey(
        sessionToken: String,
        passphrase: String,
        deviceID: String
    ) async throws -> BeeKeyToken {
        try await withOverallTimeout {
            try await self.fetchKeyWithinDeadline(
                sessionToken: sessionToken, passphrase: passphrase, deviceID: deviceID
            )
        }
    }

    private func fetchKeyWithinDeadline(
        sessionToken: String,
        passphrase: String,
        deviceID: String
    ) async throws -> BeeKeyToken {
        let ephemeral = try await mintEphemeral(sessionToken: sessionToken)
        let hosts = try await apiHosts(ephemeral: ephemeral)
        var opener = BeeRecoveryOpener(passphrase: passphrase)
        var credentials: (proof: String, secret: String)?
        var openError: BeeFetchError?

        for host in hosts {
            try Task.checkCancellation()
            do {
                let blob = try await fetchRecoveryBlob(host: host, ephemeral: ephemeral)
                credentials = try opener.open(blob)
                break
            } catch BeeFetchError.wrongPassphrase {
                openError = .wrongPassphrase
            } catch {
                // Another account API host may hold the recovery record.
            }
        }
        guard let credentials else { throw openError ?? BeeFetchError.recoveryNotFound }
        return try await fetchKeyOnHosts(
            hosts: hosts, ephemeral: ephemeral,
            proof: credentials.proof, secret: credentials.secret, deviceID: deviceID
        )
    }

    public func fetchKey(
        sessionToken: String,
        proof: String,
        secret: String,
        deviceID: String
    ) async throws -> BeeKeyToken {
        try await withOverallTimeout {
            try await self.fetchKeyWithinDeadline(
                sessionToken: sessionToken, proof: proof, secret: secret, deviceID: deviceID
            )
        }
    }

    private func fetchKeyWithinDeadline(
        sessionToken: String,
        proof: String,
        secret: String,
        deviceID: String
    ) async throws -> BeeKeyToken {
        let ephemeral = try await mintEphemeral(sessionToken: sessionToken)
        let hosts = try await apiHosts(ephemeral: ephemeral)
        return try await fetchKeyOnHosts(
            hosts: hosts, ephemeral: ephemeral,
            proof: proof, secret: secret, deviceID: deviceID
        )
    }

    private func mintEphemeral(sessionToken: String) async throws -> String {
        let response = try await send(
            host: Self.authHost, path: "/users/sessions/token", method: "POST",
            headers: ["x-bee-token": sessionToken.trimmingCharacters(in: .whitespacesAndNewlines)],
            jsonBody: [:]
        )
        if [400, 401, 403].contains(response.status) {
            throw BeeFetchError.sessionRejected(response.status)
        }
        guard (200..<300).contains(response.status) else {
            throw BeeFetchError.server("session exchange", response.status)
        }
        guard let object = response.jsonObject as? [String: Any],
              let token = object["token"] as? String, !token.isEmpty else {
            throw BeeFetchError.sessionRejected(response.status)
        }
        return token
    }

    private func apiHosts(ephemeral: String) async throws -> [String] {
        var discovered: String?
        if let response = try? await send(
            host: Self.authHost, path: "/endpoints", method: "GET",
            headers: ["x-bee-ephemeral-token": ephemeral]
        ), (200..<300).contains(response.status),
           let object = response.jsonObject as? [String: Any],
           let endpoints = object["endpoints"] as? [Any] {
            for case let endpoint as [String: Any] in endpoints {
                if endpoint["type"] as? String == "api",
                   let raw = endpoint["url"] as? String,
                   let host = Self.apiHost(fromEndpoint: raw) {
                    discovered = host
                    break
                }
            }
        }
        return ([discovered].compactMap { $0 } + Self.fallbackAPIHosts).reduce(into: []) { hosts, host in
            if !hosts.contains(host) { hosts.append(host) }
        }
    }

    private func fetchRecoveryBlob(host: String, ephemeral: String) async throws -> Data {
        for path in Self.recoveryPaths {
            let response = try await send(
                host: host, path: path, method: "GET",
                headers: ["x-bee-ephemeral-token": ephemeral]
            )
            if (200..<300).contains(response.status),
               let blob = Self.recoveryBlob(fromResponse: response.data) {
                return blob
            }
        }
        throw BeeFetchError.recoveryNotFound
    }

    private func fetchKeyOnHosts(
        hosts: [String], ephemeral: String,
        proof: String, secret: String, deviceID: String
    ) async throws -> BeeKeyToken {
        let proof = proof.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        var attempts: [String] = []
        for host in hosts {
            try Task.checkCancellation()
            var recordedAttempt = false
            _ = try? await send(
                host: host, path: "/encryption/verify", method: "POST",
                headers: [
                    "x-bee-ephemeral-token": ephemeral,
                    "x-bee-proof": proof,
                    "x-bee-secret": secret
                ],
                jsonBody: [:]
            )
            do {
                let response = try await send(
                    host: host, path: "/ble/secure-key", method: "POST",
                    headers: [
                        "x-bee-ephemeral-token": ephemeral,
                        "x-bee-proof": proof,
                        "x-bee-secret": secret
                    ],
                    jsonBody: ["device_id": deviceID.lowercased()]
                )
                if [401, 403].contains(response.status) {
                    attempts.append(secureKeyAttempt(host: host, status: response.status, data: response.data))
                    recordedAttempt = true
                    throw BeeFetchError.credentialsRejected(response.status)
                }
                guard (200..<300).contains(response.status) else {
                    attempts.append(secureKeyAttempt(host: host, status: response.status, data: response.data))
                    recordedAttempt = true
                    throw BeeFetchError.server("secure-key", response.status)
                }
                guard let token = Self.token(fromResponse: response.data) else {
                    throw BeeFetchError.unreadableResponse
                }
                guard token.belongs(to: deviceID) else { throw BeeFetchError.wrongDevice }
                return token
            } catch let error as BeeFetchError {
                if Task.isCancelled { throw CancellationError() }
                if !recordedAttempt {
                    attempts.append("\(host): \(error.localizedDescription)")
                }
            }
        }
        throw BeeFetchError.secureKeyFailed(attempts)
    }

    private func secureKeyAttempt(host: String, status: Int, data: Data) -> String {
        var result = "\(host): secure-key HTTP \(status)"
        if let detail = Self.serverErrorDetail(from: data) { result += " — \(detail)" }
        return result
    }

    public static func serverErrorDetail(from data: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        for key in ["message", "error", "detail", "code"] {
            if let value = object[key] as? String { return sanitizedServerText(value) }
            if let value = object[key] as? NSNumber { return value.stringValue }
        }
        return nil
    }

    private static func sanitizedServerText(_ text: String) -> String {
        let words = text.split(whereSeparator: { $0.isWhitespace }).map { word in
            word.count > 64 ? "[redacted]" : word
        }
        return words.joined(separator: " ").prefix(180).description
    }

    private struct Response {
        let status: Int
        let data: Data
        var jsonObject: Any? { try? JSONSerialization.jsonObject(with: data, options: .allowFragments) }
    }

    private func send(
        host: String, path: String, method: String,
        headers: [String: String], jsonBody: [String: String]? = nil
    ) async throws -> Response {
        guard Self.isBeeHost(host), let url = URL(string: "https://\(host.lowercased())\(path)") else {
            throw BeeFetchError.network("unapproved host")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if jsonBody != nil { request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type") }
        headers.forEach { request.setValue($0.value, forHTTPHeaderField: $0.key) }
        if let jsonBody { request.httpBody = try JSONSerialization.data(withJSONObject: jsonBody) }
        do {
            let (data, response) = try await session.data(for: request)
            return Response(status: (response as? HTTPURLResponse)?.statusCode ?? 0, data: data)
        } catch {
            let code = (error as? URLError)?.code.rawValue.description ?? "transport error"
            throw BeeFetchError.network(code)
        }
    }

    func withOverallTimeout<T: Sendable>(
        operation: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        let nanoseconds = UInt64(max(0, overallTimeout) * 1_000_000_000)
        return try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask(operation: operation)
            group.addTask {
                try await Task.sleep(nanoseconds: nanoseconds)
                throw BeeFetchError.network("fetch timed out")
            }
            do {
                guard let result = try await group.next() else {
                    throw BeeFetchError.network("fetch timed out")
                }
                group.cancelAll()
                return result
            } catch {
                group.cancelAll()
                throw error
            }
        }
    }

    public static func normalizePassphrase(_ passphrase: String) -> String {
        passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
            .joined(separator: " ")
    }

    public static func modernMnemonicKey(passphrase: String) throws -> Data {
        let seed = try pbkdf2(
            password: normalizePassphrase(passphrase), salt: "bee-mnemonic-seed-v2",
            iterations: 210_000, keyLength: 64, pseudoRandomAlgorithm: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
        )
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: seed),
            salt: Data("bee-hkdf-salt-v2".utf8),
            info: Data("bee-aes-key-v2".utf8), outputByteCount: 32
        ).withUnsafeBytes { Data($0) }
    }

    public static func legacyMnemonicKey(passphrase: String) throws -> Data {
        try pbkdf2(
            password: normalizePassphrase(passphrase), salt: "bee-mnemonic-seed-v1",
            iterations: 120_000, keyLength: 32, pseudoRandomAlgorithm: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
        )
    }

    public static func openProofSecret(recoveryBlob: Data, aesKey: Data) throws -> (proof: String, secret: String) {
        let recoveryBlob = Data(recoveryBlob)
        guard recoveryBlob.count > 28 else { throw BeeFetchError.wrongPassphrase }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: recoveryBlob.prefix(12)),
                ciphertext: recoveryBlob.subdata(in: 12..<(recoveryBlob.count - 16)),
                tag: recoveryBlob.suffix(16)
            )
            let plaintext = try AES.GCM.open(box, using: SymmetricKey(data: aesKey))
            guard let object = try JSONSerialization.jsonObject(with: plaintext) as? [String: Any],
                  let proof = (object["x-bee-proof"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  let secret = (object["x-bee-secret"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !proof.isEmpty, !secret.isEmpty else { throw BeeFetchError.wrongPassphrase }
            return (proof, secret)
        } catch {
            throw BeeFetchError.wrongPassphrase
        }
    }

    private static func pbkdf2(
        password: String, salt: String, iterations: Int, keyLength: Int,
        pseudoRandomAlgorithm: CCPseudoRandomAlgorithm
    ) throws -> Data {
        var derived = Data(count: keyLength)
        let passwordData = Data(password.utf8)
        let saltData = Data(salt.utf8)
        let status = derived.withUnsafeMutableBytes { derivedBytes in
            passwordData.withUnsafeBytes { passwordBytes in
                saltData.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.baseAddress?.assumingMemoryBound(to: Int8.self), passwordData.count,
                        saltBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), saltData.count,
                        pseudoRandomAlgorithm, UInt32(iterations),
                        derivedBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), keyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw BeeFetchError.wrongPassphrase }
        return derived
    }

    public static func token(fromResponse data: Data) -> BeeKeyToken? {
        func candidate(_ string: String) -> BeeKeyToken? {
            let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
            if let bytes = hexBytes(trimmed), let token = BeeKeyToken(data: bytes) { return token }
            if let bytes = base64Bytes(trimmed), let token = BeeKeyToken(data: bytes) { return token }
            return nil
        }
        func walk(_ value: Any) -> BeeKeyToken? {
            if let string = value as? String { return candidate(string) }
            if let dictionary = value as? [String: Any] {
                for child in dictionary.values { if let found = walk(child) { return found } }
            }
            if let array = value as? [Any] {
                for child in array { if let found = walk(child) { return found } }
            }
            return nil
        }
        if let object = try? JSONSerialization.jsonObject(with: data, options: .allowFragments), let found = walk(object) {
            return found
        }
        return BeeKeyToken(data: data)
    }

    public static func recoveryBlob(fromResponse data: Data) -> Data? {
        guard let object = try? JSONSerialization.jsonObject(with: data, options: .allowFragments) else {
            return data.count > 28 ? data : nil
        }
        return unwrapRecoveryValue(object, depth: 0)
    }

    private static func unwrapRecoveryValue(_ value: Any, depth: Int) -> Data? {
        guard depth <= 4 else { return nil }
        if let string = value as? String, let decoded = base64Bytes(string), decoded.count > 28 {
            if let nested = try? JSONSerialization.jsonObject(with: decoded, options: .allowFragments) {
                return unwrapRecoveryValue(nested, depth: depth + 1)
            }
            return decoded
        }
        if let dictionary = value as? [String: Any] {
            for key in ["cipherText", "ciphertext", "blob", "recovery", "data"] {
                if let child = dictionary[key], let found = unwrapRecoveryValue(child, depth: depth + 1) {
                    return found
                }
            }
            var best: Data?
            for child in dictionary.values {
                if let found = unwrapRecoveryValue(child, depth: depth + 1),
                   best == nil || found.count > best!.count {
                    best = found
                }
            }
            return best
        }
        if let array = value as? [Any] {
            var best: Data?
            for child in array {
                if let found = unwrapRecoveryValue(child, depth: depth + 1),
                   best == nil || found.count > best!.count {
                    best = found
                }
            }
            return best
        }
        return nil
    }

    private static func hexBytes(_ string: String) -> Data? {
        guard !string.isEmpty, string.count.isMultiple(of: 2), string.allSatisfy(\.isHexDigit) else { return nil }
        var data = Data()
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            guard let byte = UInt8(string[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }

    private static func base64Bytes(_ string: String) -> Data? {
        let compact = string.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !compact.isEmpty else { return nil }
        let padded = compact.padding(toLength: ((compact.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
        return Data(base64Encoded: padded)
    }
}

private struct BeeRecoveryOpener {
    let passphrase: String
    var modernKey: Data?
    var legacyKey: Data?

    mutating func open(_ blob: Data) throws -> (proof: String, secret: String) {
        if modernKey == nil { modernKey = try BeeAccountAuth.modernMnemonicKey(passphrase: passphrase) }
        if let result = try? BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: modernKey!) {
            return result
        }
        if legacyKey == nil { legacyKey = try BeeAccountAuth.legacyMnemonicKey(passphrase: passphrase) }
        return try BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: legacyKey!)
    }
}
