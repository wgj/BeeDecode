import Foundation

public enum BeeCommand: UInt16, Sendable {
    case setDeviceState = 0xC006
    case getDeviceState = 0xC00A
    case getFirmwareVersion = 0xC005
    case getSessionNonce = 0xC019
    case getSecureIDs = 0xC01B

    public var request: Data {
        Data([UInt8(rawValue & 0xFF), UInt8(rawValue >> 8)])
    }

    public func request(payload: UInt8) -> Data {
        var data = request
        data.append(payload)
        return data
    }
}

public struct BeeControlMessage: Equatable, Sendable {
    public let status: UInt16
    public let command: UInt16?
    public let payload: Data

    public var answeredCommand: UInt16? {
        if status == 0x8000 { return command }
        if status & 0xFF00 == 0xC000 { return status }
        return nil
    }

    public static func parse(_ data: Data) -> BeeControlMessage? {
        let bytes = [UInt8](data)
        guard bytes.count >= 2 else { return nil }
        let status = UInt16(bytes[0]) | UInt16(bytes[1]) << 8
        if status == 0x8000 {
            guard bytes.count >= 4 else { return nil }
            let command = UInt16(bytes[2]) | UInt16(bytes[3]) << 8
            return BeeControlMessage(status: status, command: command, payload: Data(data.dropFirst(4)))
        }
        return BeeControlMessage(status: status, command: nil, payload: Data(data.dropFirst(2)))
    }
}

public struct BeeSecureIDs: Equatable, Sendable {
    public let deviceID: String
    public let isSealed: Bool

    public static func parse(_ payload: Data) -> BeeSecureIDs? {
        let payload = Data(payload)
        guard payload.count >= 9 else { return nil }
        return BeeSecureIDs(
            deviceID: payload.prefix(8).map { String(format: "%02x", $0) }.joined(),
            isSealed: payload[8] != 0
        )
    }
}

public enum BeeCodec: UInt8, Sendable {
    case opus = 0
    case aac = 1
    case unknown = 0xFF

    public static func parseState(_ payload: Data) -> (recording: Bool, codec: BeeCodec)? {
        let payload = Data(payload)
        guard payload.count >= 2 else { return nil }
        return (payload[0] == 1, BeeCodec(rawValue: payload[1]) ?? .unknown)
    }
}

public struct BeeKeyToken: Equatable, Sendable {
    public static let length = 108
    public let data: Data

    public init?(data: Data) {
        var bytes = Data(data)
        if bytes.count == Self.length + 2, bytes.starts(with: [0x18, 0xC0]) {
            bytes = Data(bytes.dropFirst(2))
        }
        guard bytes.count == Self.length else { return nil }
        self.data = bytes
    }

    public static func parse(_ text: String) -> BeeKeyToken? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withoutPrefixes = trimmed.replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: "0X", with: "")
        let hex = withoutPrefixes.filter { !$0.isWhitespace && $0 != ":" && $0 != "," && $0 != "-" }
        if !hex.isEmpty, hex.count.isMultiple(of: 2), hex.allSatisfy(\.isHexDigit) {
            var data = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
                data.append(byte)
                index = next
            }
            if let token = BeeKeyToken(data: data) { return token }
        }
        let compact = trimmed.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padded = compact.padding(toLength: ((compact.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
        guard let data = Data(base64Encoded: padded) else { return nil }
        return BeeKeyToken(data: data)
    }

    public var deviceID: String {
        data.subdata(in: 4..<12).map { String(format: "%02x", $0) }.joined()
    }

    public var audioKey: Data { data.subdata(in: 12..<28) }

    public func belongs(to deviceID: String) -> Bool {
        self.deviceID == deviceID.lowercased()
    }
}

public struct BeeAudioPacket: Equatable, Sendable {
    public let sequence: UInt32
    public let ciphertext: Data

    public static func parse(_ data: Data) -> BeeAudioPacket? {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return nil }
        let sequence = UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 |
            UInt32(bytes[2]) << 8 | UInt32(bytes[3])
        return BeeAudioPacket(sequence: sequence, ciphertext: Data(data.dropFirst(4)))
    }

    public func counterBlock(nonce: Data) -> Data? {
        guard nonce.count == 12 else { return nil }
        var counter = nonce
        counter.append(UInt8((sequence >> 24) & 0xFF))
        counter.append(UInt8((sequence >> 16) & 0xFF))
        counter.append(UInt8((sequence >> 8) & 0xFF))
        counter.append(UInt8(sequence & 0xFF))
        return counter
    }
}

public struct BeeADTSAssembler: Sendable {
    public static let maximumFrameLength = 2_048
    private var buffer = Data()
    public private(set) var framesFound = 0

    public init() {}

    public mutating func append(_ data: Data) -> [Data] {
        buffer.append(data)
        var frames: [Data] = []
        var offset = 0
        let bytes = [UInt8](buffer)

        while offset + 7 <= bytes.count {
            guard isSync(bytes, offset) else {
                offset += 1
                continue
            }
            let sampleRateIndex = Int((bytes[offset + 2] >> 2) & 0x0F)
            let headerLength = bytes[offset + 1] & 0x01 == 1 ? 7 : 9
            let length = Int(bytes[offset + 3] & 0x03) << 11 |
                Int(bytes[offset + 4]) << 3 | Int(bytes[offset + 5]) >> 5
            guard sampleRateIndex <= 12,
                  length > headerLength,
                  length <= Self.maximumFrameLength else {
                offset += 1
                continue
            }
            if offset + length > bytes.count { break }
            if offset + length + 2 <= bytes.count,
               !isSync(bytes, offset + length) {
                offset += 1
                continue
            }
            framesFound += 1
            frames.append(buffer.subdata(in: offset..<(offset + length)))
            offset += length
        }

        if offset > 0 { buffer = Data(buffer.dropFirst(offset)) }
        if buffer.count > 16_384 { buffer.removeAll() }
        return frames
    }

    public mutating func reset() {
        buffer.removeAll()
        framesFound = 0
    }

    private func isSync(_ bytes: [UInt8], _ offset: Int) -> Bool {
        bytes[offset] == 0xFF && bytes[offset + 1] & 0xF6 == 0xF0
    }
}
