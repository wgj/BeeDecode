# Protocol and source provenance

The implementation was written for this prototype from the documented Bee control/audio format and Amazon's description of owner-checked session signing.

The following material from BasedHardware/Omi is used under the MIT license reproduced in `LICENSE-Omi.txt`:

- protocol details, modern and legacy recovery derivations, current API-host discovery, and request format from pull request [#27791](https://github.com/BasedHardware/omi/pull/27791), reviewed head `a1b58c895411c6974552bb0c7fab7f70c5f6b155`;
- public Bee root and intermediate CA certificates;
- recovery-phrase test vectors.

References:

- [Omi `bee_cloud_api.dart`](https://github.com/BasedHardware/omi/blob/a1b58c895411c6974552bb0c7fab7f70c5f6b155/app/lib/services/devices/connectors/bee_cloud_api.dart)
- [Omi `bee_protocol.dart`](https://github.com/BasedHardware/omi/blob/a1b58c895411c6974552bb0c7fab7f70c5f6b155/app/lib/services/devices/connectors/bee_protocol.dart)
- [Omi `bee_cloud_api_test.dart`](https://github.com/BasedHardware/omi/blob/a1b58c895411c6974552bb0c7fab7f70c5f6b155/app/test/unit/bee_cloud_api_test.dart)
- [Amazon Bee Private Compute whitepaper, section 3](https://assets.aboutamazon.com/e2/08/33b1c16f4f7aac03699c3fdfab33/beeprivatecompute-whitepaper-09-23-26.pdf#page=7)

[Coral-coder/Myna](https://github.com/Coral-coder/Myna) was also examined as protocol research. No declared license was found for that repository, and its source was not copied into this package. No Myna source is included.

The separate AES-CCM/LTK proposal in Omi issue #3539 was discarded: it was an AI-generated, unimplemented feature request with no known-answer hardware evidence. The implemented audio layer is AES-128-CTR with a fresh 12-byte session nonce and a four-byte big-endian packet sequence.
