# Protocol and implementation notes

## Verified hardware result

On a physical Bee Eclipse running firmware 1.0.14, the app completed a five-second capture with 41 Bluetooth packets, 77 valid ADTS frames, 78,848 decoded PCM frames, and zero decryption failures. It muted automatically, and the owner heard the test phrase. This does not establish compatibility with other models or firmware.

## BLE and audio

- Advertised service aliases: `D5C4` and `03D5D5C4-A86C-11EE-9D89-8F2089A49E7E`.
- Control: `05E1F93C-D8D0-5ED8-DD88-379E4C1A3E3E`.
- Audio: `B189A505-A86C-11EE-A5FB-8F2089A49E7E`.
- `0xC01B`: secure device ID and sealed state. The current app requires an existing sealed key and never issues `SetEncryptionKey`.
- `0xC019`: fresh 12-byte session nonce.
- `0xC00A`: device state and codec. Require muted AAC before testing.
- `0xC006` payload `01` starts recording; payload `00` mutes. The prototype mutes five seconds after the user starts.
- `0xC005`: firmware; display `payload[2].payload[1].payload[0]`.

Enable control notifications before commands. Subscribe to audio only after the device token and fresh nonce are present.

Audio notifications contain a four-byte big-endian sequence followed by ciphertext. AES-128-CTR uses token bytes `12..<28` as the key and `sessionNonce(12) || sequence(4 BE)` as the initial counter block. Counter increment is big-endian across blocks within a packet. Decrypted bytes form a continuous ADTS stream. `AVAudioFile` validates PCM output; `eofErr` (`-39`) after decoded audio is normal EOF.

Control OK replies use `0x8000`, the echoed command ID, then payload. Bare replies and state event `0xA003` are also handled.

## Device token and recovery

The 108-byte Bee token embeds the eight-byte secure device ID at bytes `4..<12`; the app rejects tokens issued for another device. The secure-key body is `{"device_id": "<16 lowercase hex chars>"}`.

Recovery data can be nested:

```text
{"ok":true,"blob":base64(JSON({"cipherText":base64(rawGCM),"version":1}))}
```

Unwrap to raw `[12-byte IV][ciphertext][16-byte tag]` before AES-GCM. Try modern PBKDF2-HMAC-SHA512/HKDF and legacy PBKDF2-HMAC-SHA256 derivation in that order. The envelope version does not reliably select the KDF; the verified v1 example opened with the modern derivation.

The PEM files in `App/Resources` and `Tools/ca` are public Bee root/intermediate CA certificates. The iPhone `URLSession` path still fails for `api-3.ce-beeai-services.com` with `-1200` even after a successful trust evaluation; direct Mac HTTPS with the same public chain works. The public app therefore exposes the proven Mac token-import path and does not weaken TLS validation.

## Source map

- `App/Sources/BeeConnection.swift`: BLE discovery, handshake, timed capture, automatic mute, and AAC output.
- `App/Sources/BeeKeyStore.swift`: this-device-only token storage.
- `Sources/BeeDecodeCore`: protocol, AES-CTR, ADTS, recovery, and response parsing.
- `Tests/BeeDecodeCoreTests`: 18 tests covering NIST AES-CTR, recovery vectors, nested envelopes, sliced `Data`, and mocked network failures.
- `Tools`: mobile-session capture and Mac key generation, with 10 offline tests.

## Next development step

The next scoped feature is on-device transcription and user-reviewable Markdown notes, followed by explicit export to the Mac. Preserve the tested BLE/AES/AAC path and the five-second manual-capture boundary while implementing that feature.
