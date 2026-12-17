import Foundation
import CommonCrypto

public struct BeeAudioDecryptor: Sendable {
    public enum DecryptError: Error, Equatable {
        case badKeyLength
        case badCounterLength
        case cryptorFailed(Int32)
    }

    private let key: Data

    public init(key: Data) throws {
        guard key.count == kCCKeySizeAES128 else { throw DecryptError.badKeyLength }
        self.key = key
    }

    public func decrypt(ciphertext: Data, counter: Data) throws -> Data {
        guard counter.count == kCCBlockSizeAES128 else { throw DecryptError.badCounterLength }
        guard !ciphertext.isEmpty else { return Data() }

        var cryptor: CCCryptorRef?
        let createStatus = key.withUnsafeBytes { keyBytes in
            counter.withUnsafeBytes { counterBytes in
                CCCryptorCreateWithMode(
                    CCOperation(kCCDecrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding), counterBytes.baseAddress,
                    keyBytes.baseAddress, key.count, nil, 0, 0,
                    CCModeOptions(kCCModeOptionCTR_BE), &cryptor
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptor else {
            throw DecryptError.cryptorFailed(createStatus)
        }
        defer { CCCryptorRelease(cryptor) }

        var output = Data(count: ciphertext.count)
        var moved = 0
        let outputCount = output.count
        let status = output.withUnsafeMutableBytes { outputBytes in
            ciphertext.withUnsafeBytes { inputBytes in
                CCCryptorUpdate(
                    cryptor, inputBytes.baseAddress, ciphertext.count,
                    outputBytes.baseAddress, outputCount, &moved
                )
            }
        }
        guard status == kCCSuccess else { throw DecryptError.cryptorFailed(status) }
        output.removeSubrange(moved..<output.count)
        return output
    }

    public func decrypt(packet: BeeAudioPacket, nonce: Data) throws -> Data {
        guard let counter = packet.counterBlock(nonce: nonce) else {
            throw DecryptError.badCounterLength
        }
        return try decrypt(ciphertext: packet.ciphertext, counter: counter)
    }
}
