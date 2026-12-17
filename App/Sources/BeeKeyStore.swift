import Foundation
import Security
import BeeDecodeCore

enum BeeKeyStore {
    private static let service = "com.wgj.BeeDecode.audio-key"

    static func save(_ token: BeeKeyToken, deviceID: String) throws {
        let query = baseQuery(deviceID: deviceID)
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData] = token.data
        item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status) }
    }

    static func load(deviceID: String) -> BeeKeyToken? {
        var query = baseQuery(deviceID: deviceID)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return BeeKeyToken(data: data)
    }

    private static func baseQuery(deviceID: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: deviceID,
            kSecAttrSynchronizable: false
        ]
    }

    struct KeychainError: Error, LocalizedError {
        let status: OSStatus
        init(_ status: OSStatus) { self.status = status }
        var errorDescription: String? { "Secure key storage failed (status \(status))." }
    }
}
