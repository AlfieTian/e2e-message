# Changelog

## [v0.2.1]

### Security
- Roll back the Double Ratchet on any decrypt failure (AEAD mismatch or out-of-range message number with a forged ratchet pub key), preventing a forged header from desynchronising the receiver
- Reject repeated `key` imports so a second peer key cannot overwrite an established session
- Exclude encrypt/decrypt/key inputs from the liner history file
- Harden the release workflow against shell injection from the `tag` input and validate tag format

### Changed
- Bump minimum Go to 1.25 and `golang.org/x/crypto` to v0.50.0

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
