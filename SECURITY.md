# Security

Bee Decode handles account and device credentials. Never publish session tokens, recovery passphrases, proof/secret values, 108-byte device tokens, recovery blobs, private proxy CA files, or captured audio.

`Tools/private/` and `Tools/mitmproxy-ca/` are intentionally ignored by Git. Run `./Scripts/check-secrets.sh` before every commit and inspect `git diff --cached` before pushing.

If you accidentally commit a credential, do not rely on a later deletion commit to protect it. Revoke or replace it where possible, then rewrite the affected branch history. If you find a vulnerability, open a GitHub issue with credentials and personal device identifiers removed.

This is an unofficial interoperability project, not a Bee or Amazon security-contact channel.
