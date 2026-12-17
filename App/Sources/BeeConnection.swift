import Foundation
import CoreBluetooth
import AVFoundation
import BeeDecodeCore

@MainActor
final class BeeConnection: NSObject, ObservableObject {
    enum Stage: Equatable {
        case idle, scanning, connecting, handshaking, ready
        case capturing, finishing
        case finished(String), failed(String)
    }

    @Published private(set) var stage: Stage = .idle
    @Published private(set) var deviceID = ""
    @Published private(set) var firmware = "—"
    @Published private(set) var hasStoredKey = false
    @Published private(set) var packetCount = 0
    @Published private(set) var frameCount = 0
    @Published private(set) var pcmFrameCount = 0
    @Published private(set) var decryptionFailures = 0
    @Published private(set) var audioFile: URL?
    @Published private(set) var discoveryDetail = ""

    private let advertisedServiceUUID = CBUUID(string: "D5C4")
    private let serviceUUID = CBUUID(string: "03D5D5C4-A86C-11EE-9D89-8F2089A49E7E")
    private let controlUUID = CBUUID(string: "05E1F93C-D8D0-5ED8-DD88-379E4C1A3E3E")
    private let audioUUID = CBUUID(string: "B189A505-A86C-11EE-A5FB-8F2089A49E7E")

    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var control: CBCharacteristic?
    private var audio: CBCharacteristic?
    private var expectedCommand: BeeCommand?
    private var responseTimer: DispatchWorkItem?
    private var discoveryTimer: DispatchWorkItem?
    private var stopTimer: DispatchWorkItem?
    private var discoveredIDs = Set<UUID>()
    private let knownPeripheralKey = "BeeDecode.knownPeripheralUUID"
    private var nonce: Data?
    private var codec: BeeCodec = .unknown
    private var keyToken: BeeKeyToken?
    private var decryptor: BeeAudioDecryptor?
    private var assembler = BeeADTSAssembler()
    private var decodedADTS = Data()
    private var captureRequested = false
    private var captureProblem: String?

    var canCapture: Bool {
        stage == .ready && hasStoredKey && nonce != nil && codec == .aac
    }

    func connect() {
        cleanConnection()
        stage = .scanning
        deviceID = ""
        firmware = "—"
        hasStoredKey = false
        nonce = nil
        codec = .unknown
        audioFile = nil
        discoveryDetail = ""
        discoveredIDs.removeAll()
        central = CBCentralManager(delegate: self, queue: DispatchQueue.main)
    }

    func disconnect() {
        if stage == .capturing {
            requestMute()
            return
        }
        cleanConnection()
        discoveryDetail = ""
        stage = .idle
    }

    func refreshStoredKey() {
        keyToken = deviceID.isEmpty ? nil : BeeKeyStore.load(deviceID: deviceID)
        hasStoredKey = keyToken != nil
    }

    func startCapture() {
        guard canCapture, let peripheral, let audio, let keyToken, let nonce else { return }
        do {
            decryptor = try BeeAudioDecryptor(key: keyToken.audioKey)
        } catch {
            stage = .failed("The stored key is not a 16-byte AES audio key.")
            return
        }
        packetCount = 0
        frameCount = 0
        pcmFrameCount = 0
        decryptionFailures = 0
        decodedADTS.removeAll()
        assembler.reset()
        audioFile = nil
        captureProblem = nil
        captureRequested = true
        stage = .capturing
        self.nonce = nonce
        peripheral.setNotifyValue(true, for: audio)
        if audio.isNotifying { beginRecording() }
    }

    private func scan() {
        guard let central, central.state == .poweredOn, stage == .scanning else { return }
        discoveryDetail = "Bluetooth is on. Looking for D5C4 or the full Bee service…"
        armDiscoveryTimeout()

        let linked = central.retrieveConnectedPeripherals(withServices: [advertisedServiceUUID, serviceUUID])
        guard linked.count <= 1 else {
            fail("More than one Bee is connected in iOS. Disconnect the other Bee and retry.")
            return
        }
        if let peripheral = linked.first {
            connectTo(peripheral, detail: "Eclipse is already connected in iOS. Connecting…")
            return
        }

        if let saved = UserDefaults.standard.string(forKey: knownPeripheralKey),
           let identifier = UUID(uuidString: saved),
           let peripheral = central.retrievePeripherals(withIdentifiers: [identifier]).first {
            connectTo(peripheral, detail: "Using the previously connected Eclipse…")
            return
        }

        guard !central.isScanning else { return }
        central.scanForPeripherals(withServices: [advertisedServiceUUID, serviceUUID], options: [
            CBCentralManagerScanOptionAllowDuplicatesKey: true
        ])
    }

    private func connectTo(_ peripheral: CBPeripheral, detail: String) {
        guard let central else { return }
        discoveredIDs.insert(peripheral.identifier)
        guard discoveredIDs.count == 1 else {
            fail("More than one Bee was found. Move the other Bee away and retry.")
            return
        }
        central.stopScan()
        self.peripheral = peripheral
        peripheral.delegate = self
        discoveryDetail = detail
        stage = .connecting
        armDiscoveryTimeout()
        central.connect(peripheral, options: [CBConnectPeripheralOptionNotifyOnDisconnectionKey: true])
    }

    private func armDiscoveryTimeout() {
        discoveryTimer?.cancel()
        let timer = DispatchWorkItem { [weak self] in
            guard let self else { return }
            switch self.stage {
            case .scanning:
                self.fail("No Eclipse found in 20 seconds. Keep it powered and close to the iPhone, then retry.")
            case .connecting:
                self.fail("The Eclipse was found but did not connect in 20 seconds. Close Bee and retry.")
            default:
                break
            }
        }
        discoveryTimer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + 20, execute: timer)
    }

    private func send(_ command: BeeCommand, payload: UInt8? = nil) {
        guard let peripheral, let control else { return }
        responseTimer?.cancel()
        expectedCommand = command
        let data = payload.map { command.request(payload: $0) } ?? command.request
        let type: CBCharacteristicWriteType = control.properties.contains(.write) ? .withResponse : .withoutResponse
        peripheral.writeValue(data, for: control, type: type)

        let timer = DispatchWorkItem { [weak self] in
            guard let self, self.expectedCommand == command else { return }
            if self.stage == .capturing {
                self.requestMute(problem: "A Bluetooth command timed out. Mute was requested.")
            } else if self.stage == .finishing {
                self.completeCapture(muteConfirmed: false, problem: "Mute was not confirmed. Check the Eclipse.")
            } else {
                self.fail("The Eclipse did not answer a Bluetooth command.")
            }
        }
        responseTimer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: timer)
    }

    private func beginRecording() {
        guard captureRequested, stage == .capturing else { return }
        send(.setDeviceState, payload: 1)
    }

    private func armAutomaticMute() {
        stopTimer?.cancel()
        let timer = DispatchWorkItem { [weak self] in self?.requestMute() }
        stopTimer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: timer)
    }

    private func requestMute(problem: String? = nil) {
        guard stage == .capturing || stage == .finishing else { return }
        captureProblem = problem ?? captureProblem
        captureRequested = false
        stopTimer?.cancel()
        stage = .finishing
        send(.setDeviceState, payload: 0)

        let fallback = DispatchWorkItem { [weak self] in
            self?.completeCapture(muteConfirmed: false, problem: "Mute was not confirmed. Check the Eclipse.")
        }
        stopTimer = fallback
        DispatchQueue.main.asyncAfter(deadline: .now() + 2, execute: fallback)
    }

    private func completeCapture(muteConfirmed: Bool, problem: String? = nil) {
        guard stage == .capturing || stage == .finishing else { return }
        responseTimer?.cancel()
        stopTimer?.cancel()
        expectedCommand = nil
        captureRequested = false
        if let audio { peripheral?.setNotifyValue(false, for: audio) }
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }

        let finalProblem = problem ?? captureProblem
        do {
            let result = try saveAndValidateAudio()
            audioFile = result.url
            pcmFrameCount = result.frames
            let muteNote = muteConfirmed ? "Muted" : "Mute unconfirmed"
            let detail = finalProblem.map { " \($0)" } ?? ""
            stage = .finished("\(muteNote). Decoded \(result.frames) PCM frames into a local AAC file.\(detail)")
        } catch {
            let muteNote = muteConfirmed ? "Eclipse muted" : "Mute unconfirmed; check the Eclipse"
            stage = .failed("\(muteNote). \(finalProblem ?? error.localizedDescription)")
        }
    }

    private func saveAndValidateAudio() throws -> (url: URL, frames: Int) {
        guard frameCount > 0, !decodedADTS.isEmpty else {
            throw CaptureError.noAudio
        }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let name = "Eclipse-\(formatter.string(from: Date()).replacingOccurrences(of: ":", with: "-")).aac"
        let directory = try FileManager.default.url(
            for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let url = directory.appendingPathComponent(name)
        try decodedADTS.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([
            .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication
        ], ofItemAtPath: url.path)

        let file = try AVAudioFile(forReading: url)
        var total = 0
        while true {
            guard let buffer = AVAudioPCMBuffer(pcmFormat: file.processingFormat, frameCapacity: 4_096) else {
                throw CaptureError.noPCM
            }
            do {
                try file.read(into: buffer)
            } catch let error as NSError where error.domain == NSOSStatusErrorDomain && error.code == -39 {
                break
            }
            if buffer.frameLength == 0 { break }
            total += Int(buffer.frameLength)
        }
        guard total > 0 else { throw CaptureError.noPCM }
        return (url, total)
    }

    private func fail(_ message: String) {
        if stage == .capturing {
            requestMute(problem: message)
            return
        }
        if stage == .finishing {
            completeCapture(muteConfirmed: false, problem: message)
            return
        }
        responseTimer?.cancel()
        discoveryTimer?.cancel()
        stopTimer?.cancel()
        cleanConnection()
        stage = .failed(message)
    }

    private func cleanConnection() {
        responseTimer?.cancel()
        discoveryTimer?.cancel()
        stopTimer?.cancel()
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }
        central?.stopScan()
        peripheral = nil
        control = nil
        audio = nil
        expectedCommand = nil
        captureRequested = false
        decryptor = nil
        central = nil
    }

    private func handleControl(_ data: Data) {
        guard let message = BeeControlMessage.parse(data) else { return }
        if message.status == 0xA003, let state = BeeCodec.parseState(message.payload) {
            if !state.recording && stage == .finishing { completeCapture(muteConfirmed: true) }
            return
        }
        if [0x8001, 0x8002, 0x8003].contains(message.status) {
            if stage == .capturing || stage == .finishing {
                completeCapture(muteConfirmed: false, problem: "The Eclipse rejected a capture command. Check mute.")
            } else {
                fail("The Eclipse rejected a handshake command (\(String(message.status, radix: 16))).")
            }
            return
        }
        guard let answered = message.answeredCommand,
              let expected = expectedCommand,
              answered == expected.rawValue else { return }
        responseTimer?.cancel()
        expectedCommand = nil

        switch expected {
        case .getSecureIDs:
            guard let ids = BeeSecureIDs.parse(message.payload) else {
                fail("The secure device ID reply was unreadable.")
                return
            }
            deviceID = ids.deviceID
            refreshStoredKey()
            guard ids.isSealed else {
                fail("This Eclipse has no installed audio key. This test build does not change device keys; complete one official setup first.")
                return
            }
            send(.getSessionNonce)
        case .getSessionNonce:
            guard message.payload.count >= 12 else {
                fail("The session nonce reply was unreadable.")
                return
            }
            nonce = Data(message.payload.prefix(12))
            send(.getDeviceState)
        case .getDeviceState:
            guard let state = BeeCodec.parseState(message.payload) else {
                fail("The device-state reply was unreadable.")
                return
            }
            guard !state.recording else {
                fail("The Eclipse is already listening. Mute it, then reconnect for the controlled test.")
                return
            }
            codec = state.codec
            guard codec == .aac else {
                fail("This test expects AAC audio; the Eclipse reported \(codec).")
                return
            }
            send(.getFirmwareVersion)
        case .getFirmwareVersion:
            if message.payload.count >= 3 {
                firmware = "\(message.payload[2]).\(message.payload[1]).\(message.payload[0])"
            }
            stage = .ready
        case .setDeviceState:
            if stage == .capturing && captureRequested {
                armAutomaticMute()
            } else if stage == .finishing {
                completeCapture(muteConfirmed: true)
            }
        }
    }

    private func handleAudio(_ data: Data) {
        guard stage == .capturing || stage == .finishing,
              let decryptor, let nonce,
              let packet = BeeAudioPacket.parse(data) else { return }
        packetCount += 1
        do {
            let plaintext = try decryptor.decrypt(packet: packet, nonce: nonce)
            let frames = assembler.append(plaintext)
            frameCount = assembler.framesFound
            frames.forEach { decodedADTS.append($0) }
        } catch {
            decryptionFailures += 1
        }
    }

    enum CaptureError: LocalizedError {
        case noAudio, noPCM
        var errorDescription: String? {
            switch self {
            case .noAudio: return "No valid AAC frames decoded. The key, nonce, or packet framing did not match."
            case .noPCM: return "AAC frames were found, but AVFoundation decoded no PCM samples."
            }
        }
    }
}

extension BeeConnection: CBCentralManagerDelegate {
    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        MainActor.assumeIsolated {
            if central.state == .poweredOn { scan() }
            else if central.state != .unknown { fail("Bluetooth is unavailable or not authorized (\(central.state.rawValue)).") }
        }
    }

    nonisolated func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        MainActor.assumeIsolated {
            guard central === self.central, stage == .scanning else { return }
            let services = advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] ?? []
            guard services.contains(advertisedServiceUUID) || services.contains(serviceUUID),
                  (advertisementData[CBAdvertisementDataIsConnectable] as? NSNumber)?.boolValue == true else { return }
            let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? peripheral.name ?? "Bee"
            connectTo(peripheral, detail: "Found \(name) at \(RSSI) dBm. Connecting…")
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            discoveryTimer?.cancel()
            UserDefaults.standard.set(peripheral.identifier.uuidString, forKey: knownPeripheralKey)
            discoveryDetail = "Connected. Reading Eclipse state…"
            stage = .handshaking
            peripheral.discoverServices([serviceUUID])
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        MainActor.assumeIsolated {
            fail("Could not connect to the Eclipse. Close Bee and retry.")
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        MainActor.assumeIsolated {
            if stage == .capturing || stage == .finishing {
                completeCapture(muteConfirmed: false, problem: "Bluetooth disconnected before mute was confirmed.")
            } else {
                switch stage {
                case .finished, .failed, .idle:
                    break
                default:
                    stage = .failed("The Eclipse disconnected before the test.")
                }
            }
        }
    }
}

extension BeeConnection: CBPeripheralDelegate {
    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        MainActor.assumeIsolated {
            guard error == nil, let service = peripheral.services?.first(where: { $0.uuid == serviceUUID }) else {
                fail("The Bee Bluetooth service was not found.")
                return
            }
            peripheral.discoverCharacteristics([controlUUID, audioUUID], for: service)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        MainActor.assumeIsolated {
            guard error == nil,
                  let control = service.characteristics?.first(where: { $0.uuid == controlUUID }),
                  let audio = service.characteristics?.first(where: { $0.uuid == audioUUID }) else {
                fail("The Bee control or audio channel was not found.")
                return
            }
            self.control = control
            self.audio = audio
            peripheral.setNotifyValue(true, for: control)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        MainActor.assumeIsolated {
            if let error {
                fail("Bluetooth notification setup failed: \(error.localizedDescription)")
                return
            }
            if characteristic.uuid == controlUUID && characteristic.isNotifying && stage == .handshaking {
                send(.getSecureIDs)
            }
            if characteristic.uuid == audioUUID && characteristic.isNotifying && captureRequested {
                beginRecording()
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        MainActor.assumeIsolated {
            guard error == nil, let data = characteristic.value else { return }
            if characteristic.uuid == controlUUID { handleControl(data) }
            if characteristic.uuid == audioUUID { handleAudio(data) }
        }
    }
}
