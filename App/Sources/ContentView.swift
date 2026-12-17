import SwiftUI
import BeeDecodeCore

struct ContentView: View {
    @StateObject private var connection = BeeConnection()
    @State private var importedToken = ""
    @State private var importError: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Eclipse") {
                    Text(statusText).foregroundStyle(statusColor)
                    if !connection.discoveryDetail.isEmpty {
                        Text(connection.discoveryDetail)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("Device ID", value: connection.deviceID.isEmpty ? "Not read" : connection.deviceID)
                        .textSelection(.enabled)
                    LabeledContent("Firmware", value: connection.firmware)
                    LabeledContent("Audio key", value: connection.hasStoredKey ? "Stored on this iPhone" : "Missing")
                    HStack {
                        Button("Connect Eclipse") { connection.connect() }
                            .disabled(isTransitioning)
                        if connection.stage != .idle {
                            Button("Disconnect", role: .cancel) { connection.disconnect() }
                        }
                    }
                    Text("Close Bee while testing. If iOS offers an accessory-specific switch for Bee, turn it off for this test.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if !connection.deviceID.isEmpty {
                    Section("1. Import your device key") {
                        Text("Generate your own 108-byte token with Tools/fetch_key.py on your Mac, then paste it here. See the repository README for setup.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        secretField("108-byte token, hex or base64", text: $importedToken)
                        if let importError {
                            Text(importError).foregroundStyle(.red)
                        }
                        Button("Validate and store token") { importKey() }
                            .disabled(importedToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    captureSection
                }

                Section("Privacy boundary") {
                    Text("Audio is decrypted and checked on this iPhone. No audio, transcript, or key is sent to Codex. Bee is contacted only by the Mac key-fetch tool you explicitly run.")
                        .font(.footnote)
                }
            }
            .navigationTitle("Bee Decode")
        }
    }

    private var captureSection: some View {
        Section("2. Five-second local decode") {
            LabeledContent("Bluetooth packets", value: "\(connection.packetCount)")
            LabeledContent("Valid AAC frames", value: "\(connection.frameCount)")
            LabeledContent("Decoded PCM frames", value: "\(connection.pcmFrameCount)")
            LabeledContent("Decrypt failures", value: "\(connection.decryptionFailures)")
            if connection.stage == .capturing || connection.stage == .finishing {
                HStack {
                    ProgressView()
                    Text(connection.stage == .capturing ? "Listening; automatic mute in five seconds" : "Muting and validating audio")
                }
            }
            Button("Start five-second test") { connection.startCapture() }
                .disabled(!connection.canCapture)
            if !connection.hasStoredKey {
                Text("Import the matching key before starting audio.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let url = connection.audioFile {
                ShareLink(item: url) {
                    Label("Share decoded AAC", systemImage: "square.and.arrow.up")
                }
            }
        }
    }

    private var isTransitioning: Bool {
        switch connection.stage {
        case .scanning, .connecting, .handshaking, .capturing, .finishing: return true
        default: return false
        }
    }

    private var statusText: String {
        switch connection.stage {
        case .idle: return "Not connected"
        case .scanning: return "Scanning for Eclipse…"
        case .connecting: return "Connecting…"
        case .handshaking: return "Reading secure device state…"
        case .ready: return "Ready; Eclipse is muted"
        case .capturing: return "Capturing encrypted Bluetooth audio"
        case .finishing: return "Muting…"
        case .finished(let message), .failed(let message): return message
        }
    }

    private var statusColor: Color {
        if case .failed = connection.stage { return .red }
        if case .finished = connection.stage { return .green }
        return .primary
    }

    private func secretField(_ title: String, text: Binding<String>) -> some View {
        SecureField(title, text: text)
            .textContentType(.none)
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
    }

    private func importKey() {
        importError = nil
        guard let token = BeeKeyToken.parse(importedToken) else {
            importError = "Expected exactly 108 bytes, optionally preceded by 18 C0."
            return
        }
        guard token.belongs(to: connection.deviceID) else {
            importError = "This token was issued for a different device."
            return
        }
        do {
            try BeeKeyStore.save(token, deviceID: connection.deviceID)
            connection.refreshStoredKey()
            importedToken = ""
        } catch {
            importError = error.localizedDescription
        }
    }
}
