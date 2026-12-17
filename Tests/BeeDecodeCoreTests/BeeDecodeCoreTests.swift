import XCTest
import Foundation
@testable import BeeDecodeCore

final class BeeDecodeCoreTests: XCTestCase {
    func testAESCTRMatchesNISTVectorAcrossMultipleBlocks() throws {
        let key = try XCTUnwrap(Data(hex: "2b7e151628aed2a6abf7158809cf4f3c"))
        let counter = try XCTUnwrap(Data(hex: "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))
        let plaintext = try XCTUnwrap(Data(hex:
            "6bc1bee22e409f96e93d7e117393172a" +
            "ae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52ef"
        ))
        let expected = try XCTUnwrap(Data(hex:
            "874d6191b620e3261bef6864990db6ce" +
            "9806f66b7970fdff8617187bb9fffdff" +
            "5ae4df3edbd5d35e5b4f09020db03eab"
        ))
        let decryptor = try BeeAudioDecryptor(key: key)
        XCTAssertEqual(try decryptor.decrypt(ciphertext: expected, counter: counter), plaintext)
    }

    func testPacketUsesNonceAndBigEndianSequence() throws {
        let nonce = Data((0..<12).map(UInt8.init))
        let packet = try XCTUnwrap(BeeAudioPacket.parse(Data([1, 2, 3, 4, 0xAA])))
        XCTAssertEqual(packet.sequence, 0x01020304)
        XCTAssertEqual(packet.ciphertext, Data([0xAA]))
        XCTAssertEqual(packet.counterBlock(nonce: nonce), nonce + Data([1, 2, 3, 4]))
    }

    func testSecureIDsAndControlReply() throws {
        let payload = Data((4..<13).map(UInt8.init))
        var reply = Data([0x00, 0x80, 0x1B, 0xC0])
        reply.append(payload)
        let message = try XCTUnwrap(BeeControlMessage.parse(reply))
        XCTAssertEqual(message.answeredCommand, BeeCommand.getSecureIDs.rawValue)
        let ids = try XCTUnwrap(BeeSecureIDs.parse(message.payload))
        XCTAssertEqual(ids.deviceID, "0405060708090a0b")
        XCTAssertTrue(ids.isSealed)

        let padded = Data([0xAA, 0xBB]) + payload
        let sliced = try XCTUnwrap(BeeSecureIDs.parse(padded.dropFirst(2)))
        XCTAssertEqual(sliced, ids)
        let state = BeeCodec.parseState(Data([0xAA, 0x00, 0x01]).dropFirst(1))
        XCTAssertEqual(state?.recording, false)
        XCTAssertEqual(state?.codec, .aac)
    }

    func testTokenIsBoundToDeviceAndExposesOnlyCTRCredentials() throws {
        let token = try XCTUnwrap(BeeKeyToken(data: Data((0..<108).map(UInt8.init))))
        XCTAssertEqual(token.deviceID, "0405060708090a0b")
        XCTAssertTrue(token.belongs(to: "0405060708090A0B"))
        XCTAssertFalse(token.belongs(to: "0102030405060708"))
        XCTAssertEqual(token.audioKey, Data((12..<28).map(UInt8.init)))
        let sliced = try XCTUnwrap(BeeKeyToken(data: (Data([0xAA, 0xBB]) + token.data).dropFirst(2)))
        XCTAssertEqual(sliced.deviceID, token.deviceID)
        XCTAssertEqual(sliced.audioKey, token.audioKey)
        XCTAssertNil(BeeKeyToken(data: Data(repeating: 0, count: 64)))
        XCTAssertEqual(BeeKeyToken.parse("18 C0 " + token.data.hex)?.data, token.data)
        XCTAssertEqual(BeeKeyToken.parse(token.data.base64EncodedString())?.data, token.data)
    }

    func testADTSReassemblesFragmentedFrames() {
        let first = adtsFrame(payload: Data(repeating: 0x11, count: 20))
        let second = adtsFrame(payload: Data(repeating: 0x22, count: 30))
        let stream = first + second
        var assembler = BeeADTSAssembler()
        XCTAssertTrue(assembler.append(stream.prefix(9)).isEmpty)
        let frames = assembler.append(stream.dropFirst(9))
        XCTAssertEqual(frames, [first, second])
        XCTAssertEqual(assembler.framesFound, 2)
    }

    func testADTSDoesNotMistakeSignatureOrNoiseForFrames() {
        var assembler = BeeADTSAssembler()
        let frames = assembler.append(Data(repeating: 0xCC, count: 64))
        XCTAssertTrue(frames.isEmpty)
        XCTAssertEqual(assembler.framesFound, 0)
    }

    func testModernRecoveryDerivationMatchesPublishedVector() throws {
        let key = try BeeAccountAuth.modernMnemonicKey(passphrase: "  Abandon  Ability\nABLE able ")
        XCTAssertEqual(key.hex, "552875c7c5a4545607d15b226867ed7f8cc109a3946647bdd131ac7c13229785")
        let blob = try XCTUnwrap(Data(base64Encoded: RecoveryVector.modernBlob))
        let credentials = try BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: key)
        XCTAssertEqual(credentials.proof, "PROOF-abc123")
        XCTAssertEqual(credentials.secret, "SECRET-xyz789")
        let sliced = try BeeAccountAuth.openProofSecret(
            recoveryBlob: (Data([0xAA, 0xBB]) + blob).dropFirst(2), aesKey: key
        )
        XCTAssertEqual(sliced.proof, credentials.proof)
    }

    func testLegacyRecoveryDerivationMatchesPublishedVector() throws {
        let key = try BeeAccountAuth.legacyMnemonicKey(passphrase: "abandon ability able able")
        XCTAssertEqual(key.hex, "99d5ac5481ccaedd7bb845d58d10ac2cd3f1258678f89220325f52ef9510c4a3")
        let blob = try XCTUnwrap(Data(base64Encoded: RecoveryVector.legacyBlob))
        let credentials = try BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: key)
        XCTAssertEqual(credentials.proof, "PROOF-legacy1")
        XCTAssertEqual(credentials.secret, "SECRET-legacy2")
    }

    func testNestedBase64RecoveryEnvelopeMatchesLiveBeeShape() throws {
        let envelope = try JSONSerialization.data(withJSONObject: [
            "cipherText": RecoveryVector.legacyBlob,
            "version": 1
        ])
        let response = try JSONSerialization.data(withJSONObject: [
            "ok": true,
            "blob": envelope.base64EncodedString()
        ])
        let blob = try XCTUnwrap(BeeAccountAuth.recoveryBlob(fromResponse: response))
        XCTAssertEqual(blob, Data(base64Encoded: RecoveryVector.legacyBlob))
        let key = try BeeAccountAuth.legacyMnemonicKey(passphrase: "abandon ability able able")
        let credentials = try BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: key)
        XCTAssertEqual(credentials.proof, "PROOF-legacy1")
        XCTAssertEqual(credentials.secret, "SECRET-legacy2")
    }

    func testWrongPassphraseFailsAuthentication() throws {
        let key = try BeeAccountAuth.modernMnemonicKey(passphrase: "wrong words entirely")
        let blob = try XCTUnwrap(Data(base64Encoded: RecoveryVector.modernBlob))
        XCTAssertThrowsError(try BeeAccountAuth.openProofSecret(recoveryBlob: blob, aesKey: key)) {
            XCTAssertEqual($0 as? BeeFetchError, .wrongPassphrase)
        }
    }

    func testResponseParserChoosesTokenNotSignature() throws {
        let token = Data((0..<108).map(UInt8.init))
        let body = try JSONSerialization.data(withJSONObject: [
            "signature": Data(repeating: 0xCC, count: 64).base64EncodedString(),
            "token": token.base64EncodedString()
        ])
        XCTAssertEqual(BeeAccountAuth.token(fromResponse: body)?.data, token)
        let signatureOnly = try JSONSerialization.data(withJSONObject: [
            "signature": Data(repeating: 0xCC, count: 64).base64EncodedString()
        ])
        XCTAssertNil(BeeAccountAuth.token(fromResponse: signatureOnly))
        let topLevelString = Data("\"\(token.base64EncodedString())\"".utf8)
        XCTAssertEqual(BeeAccountAuth.token(fromResponse: topLevelString)?.data, token)
        let topLevelBlob = Data("\"\(RecoveryVector.modernBlob)\"".utf8)
        XCTAssertEqual(BeeAccountAuth.recoveryBlob(fromResponse: topLevelBlob), Data(base64Encoded: RecoveryVector.modernBlob))
    }

    func testHostAllowlistAndEndpointValidation() {
        XCTAssertTrue(BeeAccountAuth.isBeeHost("auth.beeai-services.com"))
        XCTAssertTrue(BeeAccountAuth.isBeeHost("api-9.ce-beeai-services.com"))
        XCTAssertFalse(BeeAccountAuth.isBeeHost("auth.beeai-services.com.example.com"))
        XCTAssertFalse(BeeAccountAuth.isBeeHost("evil-ce-beeai-services.com"))
        XCTAssertEqual(
            BeeAccountAuth.apiHost(fromEndpoint: "https://api-5.ce-beeai-services.com/v1"),
            "api-5.ce-beeai-services.com"
        )
        XCTAssertNil(BeeAccountAuth.apiHost(fromEndpoint: "http://api-5.ce-beeai-services.com"))
        XCTAssertNil(BeeAccountAuth.apiHost(fromEndpoint: "https://example.com"))
    }

    func testProofSecretFetchUsesDiscoveredHostAndSnakeCaseDeviceID() async throws {
        let token = Data((0..<108).map(UInt8.init))
        var calls: [(host: String, path: String, headers: [String: String])] = []
        var keyBody: [String: Any]?
        MockURLProtocol.handler = { request in
            let host = try XCTUnwrap(request.url?.host)
            let path = try XCTUnwrap(request.url?.path)
            calls.append((host, path, request.allHTTPHeaderFields ?? [:]))
            switch path {
            case "/users/sessions/token":
                return try Self.response(request, status: 200, json: ["token": "eph"])
            case "/endpoints":
                return try Self.response(request, status: 200, json: ["endpoints": [
                    ["type": "api", "url": "https://api-9.ce-beeai-services.com"]
                ]])
            case "/encryption/verify":
                return try Self.response(request, status: 200, json: [:])
            case "/ble/secure-key":
                XCTAssertEqual(host, "api-9.ce-beeai-services.com")
                keyBody = try XCTUnwrap(JSONSerialization.jsonObject(with: request.bodyData()) as? [String: Any])
                return try Self.response(request, status: 200, json: ["token": token.base64EncodedString()])
            default:
                return try Self.response(request, status: 404, json: [:])
            }
        }
        defer { MockURLProtocol.handler = nil }

        let auth = BeeAccountAuth(session: Self.mockSession())
        let result = try await auth.fetchKey(
            sessionToken: "session", proof: "proof", secret: "secret", deviceID: "0405060708090A0B"
        )
        XCTAssertEqual(result.data, token)
        XCTAssertEqual(keyBody?["device_id"] as? String, "0405060708090a0b")
        XCTAssertEqual(calls.first?.path, "/users/sessions/token")
        XCTAssertEqual(calls[1].path, "/endpoints")
        for call in calls where call.path != "/users/sessions/token" {
            XCTAssertNil(call.headers["x-bee-token"])
        }
    }

    func testPassphraseFetchCanRecoverOnOneHostAndFetchKeyOnAnother() async throws {
        let token = Data((0..<108).map(UInt8.init))
        MockURLProtocol.handler = { request in
            let host = try XCTUnwrap(request.url?.host)
            switch (host, request.url?.path) {
            case (_, "/users/sessions/token"):
                return try Self.response(request, status: 200, json: ["token": "eph"])
            case (_, "/endpoints"):
                return try Self.response(request, status: 404, json: [:])
            case ("auth.beeai-services.com", "/encryption/recovery"):
                return try Self.response(request, status: 200, json: ["cipherText": RecoveryVector.modernBlob])
            case (_, "/encryption/verify"):
                return try Self.response(request, status: 401, json: [:])
            case ("api-3.ce-beeai-services.com", "/ble/secure-key"):
                XCTAssertEqual(request.value(forHTTPHeaderField: "x-bee-proof"), "PROOF-abc123")
                XCTAssertEqual(request.value(forHTTPHeaderField: "x-bee-secret"), "SECRET-xyz789")
                return try Self.response(request, status: 200, json: ["token": token.base64EncodedString()])
            default:
                return try Self.response(request, status: 404, json: [:])
            }
        }
        defer { MockURLProtocol.handler = nil }
        let result = try await BeeAccountAuth(session: Self.mockSession()).fetchKey(
            sessionToken: "session", passphrase: "  Abandon  Ability\nABLE able ", deviceID: "0405060708090a0b"
        )
        XCTAssertEqual(result.data, token)
    }

    func testRejectedSessionHasObservableHTTPStatus() async {
        MockURLProtocol.handler = { request in
            try Self.response(request, status: 400, json: [:])
        }
        defer { MockURLProtocol.handler = nil }
        do {
            _ = try await BeeAccountAuth(session: Self.mockSession()).fetchKey(
                sessionToken: "developer-token", proof: "p", secret: "s", deviceID: "0405060708090a0b"
            )
            XCTFail("Expected rejection")
        } catch {
            XCTAssertEqual(error as? BeeFetchError, .sessionRejected(400))
        }
    }

    func testSecureKeyFailureReportsEachHostAndSanitizedDetail() async {
        MockURLProtocol.handler = { request in
            let host = try XCTUnwrap(request.url?.host)
            switch request.url?.path {
            case "/users/sessions/token":
                return try Self.response(request, status: 200, json: ["token": "eph"])
            case "/endpoints":
                return try Self.response(request, status: 404, json: [:])
            case "/encryption/verify":
                return try Self.response(request, status: 200, json: [:])
            case "/ble/secure-key":
                if host == "api-3.ce-beeai-services.com" {
                    return try Self.response(request, status: 400, json: ["message": "bad device_id"])
                }
                return try Self.response(request, status: 500, json: ["message": "signing unavailable"])
            default:
                return try Self.response(request, status: 404, json: [:])
            }
        }
        defer { MockURLProtocol.handler = nil }
        do {
            _ = try await BeeAccountAuth(session: Self.mockSession()).fetchKey(
                sessionToken: "session", proof: "p", secret: "s", deviceID: "0405060708090a0b"
            )
            XCTFail("Expected secure-key failure")
        } catch BeeFetchError.secureKeyFailed(let attempts) {
            let message = attempts.joined(separator: "\n")
            XCTAssertTrue(message.contains("api-3.ce-beeai-services.com: secure-key HTTP 400 — bad device_id"))
            XCTAssertTrue(message.contains("auth.beeai-services.com: secure-key HTTP 500 — signing unavailable"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testServerErrorDetailRedactsLongValuesAndIgnoresOtherFields() throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "token": "must-not-appear",
            "message": "failed " + String(repeating: "x", count: 100)
        ])
        let detail = try XCTUnwrap(BeeAccountAuth.serverErrorDetail(from: body))
        XCTAssertEqual(detail, "failed [redacted]")
        XCTAssertNil(BeeAccountAuth.serverErrorDetail(from: try JSONSerialization.data(withJSONObject: ["ok": true])))
    }

    func testOverallDeadlineCancelsWaitingOperation() async {
        let auth = BeeAccountAuth(session: Self.mockSession(), overallTimeout: 0.01)
        do {
            _ = try await auth.withOverallTimeout {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                return true
            }
            XCTFail("Expected timeout")
        } catch {
            XCTAssertEqual(error as? BeeFetchError, .network("fetch timed out"))
        }
    }

    private static func response(
        _ request: URLRequest, status: Int, json: [String: Any]
    ) throws -> (HTTPURLResponse, Data) {
        let response = try XCTUnwrap(HTTPURLResponse(
            url: XCTUnwrap(request.url), statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"]
        ))
        return (response, try JSONSerialization.data(withJSONObject: json))
    }

    private static func mockSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockURLProtocol.self]
        return URLSession(configuration: configuration)
    }

    private func adtsFrame(payload: Data) -> Data {
        let length = payload.count + 7
        var frame = Data([
            0xFF, 0xF1, 0x50,
            0x80 | UInt8((length >> 11) & 0x03),
            UInt8((length >> 3) & 0xFF),
            UInt8((length & 0x07) << 5) | 0x1F,
            0xFC
        ])
        frame.append(payload)
        return frame
    }
}

private enum RecoveryVector {
    static let modernBlob = "AAECAwQFBgcICQoLT/EDwR8VfuucDdTpTgpke5I60cp+DTgzR1ZtVI3yKI3WUqifhClc30Dgxi++GsoeoZBD0HyjPEJBZYR5a4tkVGIG3YEjY35HT88lulUU1Chekf40eb3E/cs+eN+aMC+n23fU7A=="
    static let legacyBlob = "AAECAwQFBgcICQoLILI7epmQTxL/SqcOdW+tW4G34JenyB7xLZQbnBiMjmYJzoYAKwt9jTx0TR+vIZe+sT5c7fOGedkgI3PgBVjVMMhgB8NETHFFnd20fsQ1IA=="
}

private final class MockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        do {
            let (response, data) = try Self.handler!(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private extension URLRequest {
    func bodyData() throws -> Data {
        if let httpBody { return httpBody }
        guard let stream = httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 1_024)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let count = stream.read(buffer, maxLength: 1_024)
            if count <= 0 { break }
            data.append(buffer, count: count)
        }
        return data
    }
}

private extension Data {
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        self.init()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            append(byte)
            index = next
        }
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
