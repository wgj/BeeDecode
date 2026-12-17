# Bee Decode

Bee Decode is an unofficial iPhone app and macOS toolkit for decoding audio from a Bee Eclipse you own. It preserves the existing pairing, uses a Bee-issued device key, decrypts Bluetooth audio locally with AES-128-CTR, and exports ADTS AAC after a five-second test.

**Verified on a physical Eclipse running firmware 1.0.14:** 41 Bluetooth packets, 77 valid AAC frames, 78,848 decoded PCM frames, zero decryption failures, automatic mute, and an audible test phrase. Other models and firmware are unverified.

This project is not affiliated with Bee or Amazon. It does not download Bee-generated transcripts, upload conversations, transcribe, or provide background recording.

## Requirements

- A Bee Eclipse already provisioned with the official Bee app. Keep its existing key and pairing; do not factory-reset it.
- The recovery passphrase for your Bee account.
- An iPhone running iOS 17 or later and a Mac with Xcode 27.2 and XcodeGen.
- Python 3.11 or later for the key-fetch and session-capture tools.

The Swift package has no external Swift dependencies. Python dependencies are pinned in `Tools/requirements.txt`.

## Quick start

### 1. Clone and install Python dependencies

```sh
git clone https://github.com/wgj/BeeDecode.git
cd BeeDecode
python3 -m venv .venv
.venv/bin/pip install -r Tools/requirements.txt
```

### 2. Install the app and read your Eclipse device ID

Open `App/BeeDecode.xcodeproj` in Xcode. Select your development team, set a unique bundle identifier, and install on your iPhone. The generated project is included; `App/project.yml` can regenerate it with `xcodegen generate`.

Open **Bee Decode** and tap **Connect Eclipse**. The app reads the 16-hex-character secure device ID and firmware without needing the audio key. Keep the official Bee app closed during this test.

### 3. Obtain your normal mobile session token

If you already have your normal Bee mobile `x-bee-token`, store it as `Tools/private/session-token.txt` with mode 600. Otherwise, run:

```sh
Tools/start.sh
```

Follow the [session-capture guide](Tools/README.md). The helper starts a local mitmproxy listener, prints the Mac address to enter on your iPhone, saves only an accepted session token, and stops automatically. Do not use a developer API token in place of the mobile session token.

### 4. Fetch your own device key

```sh
.venv/bin/python Tools/fetch_key.py YOUR_16_HEX_DEVICE_ID
```

Enter your recovery passphrase at the hidden prompt. The tool contacts only Bee's account services, validates that the returned 108-byte token belongs to the specified Eclipse, writes it to `Tools/private/eclipse-key-token.txt` with mode 600, and copies it to the Mac clipboard.

The recovery passphrase, proof, and secret are never printed or saved by this tool.

### 5. Import and test

1. In Bee Decode, paste the token under **1. Import your device key** and tap **Validate and store token**.
2. Tap **Start five-second test** and speak a recognizable phrase.
3. Wait for automatic mute and validation. Success requires valid AAC and nonzero decoded PCM frames.
4. Tap **Share decoded AAC** and listen to the phrase. A token response alone is not proof of audio compatibility.

The app stores the device token in this-device-only Keychain storage. Audio remains in the app container until you explicitly share it.

## Tests

```sh
./Scripts/test.sh
```

This runs 18 Swift tests, 10 Python tests when `.venv` is present, and an unsigned iOS build. To run the Python tests separately:

```sh
.venv/bin/python -m unittest discover -s Tools -p 'test_*.py' -v
```

Before committing, run the staged-secret check:

```sh
./Scripts/check-secrets.sh
```

## Current limits

- Already provisioned Eclipse with AAC. No unsealed-device provisioning or Opus support.
- Five-second, user-initiated capture only. No background recording or long-session support yet.
- No transcription, generated notes, or automatic Codex export yet.
- The Mac key-fetch path is used because the experimental iPhone `URLSession` key-fetch path still encounters an `api-3` transport failure. The app UI intentionally exposes the proven token-import path instead.

See [the protocol notes](docs/PROTOCOL.md) for implementation details and the exact recovery-envelope and TLS behavior.

## Security and privacy

`Tools/private/` and `Tools/mitmproxy-ca/` are ignored by Git. Never commit or post session tokens, recovery passphrases, proof/secret values, device tokens, recovery blobs, proxy private keys, or captured audio. See [SECURITY.md](SECURITY.md) and the [proxy cleanup guide](Tools/README.md#clean-up).

## License and attribution

Bee Decode is available under the [MIT License](LICENSE). Omi-derived protocol details, public Bee CA certificates, and test vectors are attributed in [NOTICE.md](NOTICE.md); the Omi license is included in `LICENSE-Omi.txt`.
