# Session capture and key generation

Use these tools only with your own iPhone, Bee account, Eclipse, and network. The session token and device token are credentials. Never paste them into GitHub issues, chat, source files, or commits.

## Capture the mobile session token

1. Create the Python environment from the repository root:

   ```sh
   python3 -m venv .venv
   .venv/bin/pip install -r Tools/requirements.txt
   ```

2. Start the helper:

   ```sh
   Tools/start.sh
   ```

   It prints the Mac's current LAN address and allowed client network. The helper accepts only loopback and that local network, even if the LAN uses public-looking IP addresses.

3. On the iPhone, open **Settings → Wi-Fi → ⓘ → Configure Proxy → Manual**. Enter the printed Mac address and port `8080`.

4. In Safari, open **http://mitm.it** and download the iOS certificate. Install it under **Settings → Profile Downloaded**, then enable **mitmproxy** under **Settings → General → About → Certificate Trust Settings**. Installing the profile alone is not enough.

5. Keep Bee's Bluetooth access to the Eclipse disabled and leave the Eclipse muted. Force-quit and reopen Bee. The filter watches only `POST auth.beeai-services.com/users/sessions/token`; it saves the request's `x-bee-token` only after a 2xx response and stops automatically.

The file is written as `Tools/private/session-token.txt` with mode 600. Routine flow logging is suppressed. While the proxy is active, iPhone traffic still passes through the Mac, so keep the capture short.

If Bee shows a certificate or network error, stop and remove the proxy instead of bypassing the app's protections. Do not sign out, reset the Eclipse, or change its pairing for this capture.

## Generate the Eclipse key token

Read the secure device ID in Bee Decode, then run:

```sh
.venv/bin/python Tools/fetch_key.py YOUR_16_HEX_DEVICE_ID
```

Enter your recovery passphrase at the hidden prompt. The script tries modern and legacy recovery-key derivations, including Bee's nested base64 JSON recovery envelope, and uses lowercase `device_id` in the secure-key request. It does not fetch conversations or audio.

The returned token is accepted only when it is exactly 108 bytes and its embedded device ID matches your Eclipse. Import it into the app as described in the main README.

## Clean up

After capturing, whether the key fetch succeeds or fails:

1. Set **Settings → Wi-Fi → ⓘ → Configure Proxy → Off**.
2. Disable **mitmproxy** under **Certificate Trust Settings** and remove its profile under **Settings → General → VPN & Device Management**.
3. Clear both devices' clipboards after pasting.
4. Remove `Tools/private/` and `Tools/mitmproxy-ca/` when you no longer need the credentials or local proxy CA. These directories are ignored by Git.

The proxy CA private key is never required by the app or by `fetch_key.py`. The PEM files in `Tools/ca` are public Bee signing certificates, not your proxy's private CA.
