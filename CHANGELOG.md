# Changelog

## [Unreleased]

### Security
- Post-quantum hybrid handshake: P-256 ECDH combined with ML-KEM-1024 (FIPS 203, Go standard library `crypto/mlkem`). The session master secret is `HKDF(ECDH || ML-KEM_init || ML-KEM_resp)` bound to a transcript hash of all handshake messages, so it remains secret if either algorithm is unbroken (protects recorded traffic against future quantum attacks)
- Verification words are now derived from the hybrid master secret, so substituting the ML-KEM key is detected
- Reject importing your own public key or handshake

### Fixed
- Double Ratchet state could fork permanently when both parties sent messages at the same time (crossing messages); every later message then failed to decrypt and the session had to be rebuilt. The root chain now advances only when a new peer ratchet key arrives (receive step + send step together, per the Signal specification), so both sides apply the same steps in the same order
- Late messages from a previous ratchet epoch were lost, and newer-epoch messages arriving before older ones failed. Headers now carry the previous chain length (PN) and the remaining keys of the old receiving chain are cached on epoch change
- Skipped message keys are capped at 1000 in total (oldest evicted); `GetRecvKey` is now atomic on error

### Changed
- **Breaking:** message format is now `<msgNum> <prevChainLen> <ratchetPub> <ciphertext>`; PN is authenticated as AAD
- **Breaking:** the key exchange now has two steps. `key <peer-public-key>` prints a handshake to send to the peer; `key <peer-handshake>` completes the session. Public keys grow to ~2268 Base64 chars (handshake ~2092); v0.2.x keys are rejected with an upgrade hint
- HKDF protocol salt bumped to `e2e-message-protocol-v2`

## [v0.2.1]

### Security
- Roll back the Double Ratchet on any decrypt failure (AEAD mismatch or out-of-range message number with a forged ratchet pub key), preventing a forged header from desynchronising the receiver
- Reject repeated `key` imports so a second peer key cannot overwrite an established session
- Exclude encrypt/decrypt/key inputs from the liner history file
- Harden the release workflow against shell injection from the `tag` input and validate tag format

### Changed
- Bump minimum Go to 1.25 and `golang.org/x/crypto` to v0.50.0

## [v0.2.0]

### Features
- Replace single-key AES-GCM with the Double Ratchet protocol: per-message symmetric chain keys plus a DH ratchet step on every reply, providing forward secrecy and break-in recovery
- Bind every ciphertext to its session position via GCM AAD (ratchet pub key + msgNum) for replay protection
- Zero sensitive byte slices (chain keys, message keys, DH outputs) after use

### Changed
- Combined public key now ~174 base64 chars (ECDH pub + DH ratchet pub)
- Help text and status output updated for the Double Ratchet model
- README rewritten in English; Chinese version moved to `README_zh.md`

## [v0.1.2]

### Features
- Message numbers are now plaintext and displayed in the prompt for easier conversation tracking
- Auto-decrypt when input starts with message number (no need to type 'd')

### Fixed
- Quitting the process with Ctrl+C now works

## [v0.1.1]

### Fixed
- UTF-8 input handling (backspace now works correctly with multibyte characters)

## [v0.1.0]

- Initial release
