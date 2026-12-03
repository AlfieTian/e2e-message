# E2E Message

A command-line end-to-end encryption tool. Two parties establish a secure channel by exchanging public keys, using a post-quantum hybrid key exchange (P-256 ECDH + ML-KEM-1024) and AES-256-GCM encryption with forward secrecy.

[中文文档](README_zh.md)

## Installation

### Download from Release

Go to [GitHub Releases](https://github.com/AlfieTian/e2e-message/releases) to download prebuilt binaries for your platform. Supports Linux, macOS, and Windows on multiple architectures.

### Build from Source

Requires Go 1.25 or later.

```bash
git clone git@github.com:AlfieTian/e2e-message.git
cd e2e-message
go build -o e2e-message
```

## Quick Start

### 1. Launch the Program

Both parties start the program:

```
./e2e-message
```

On startup, your public key is displayed:

```
=== E2E Message - End-to-End Encryption Tool ===

Your public key (share this with your peer):
BPx7kG... (Base64-encoded public key)
```

### 2. Exchange Public Keys

Share your public key with the other party through any channel (chat, email, etc.).

### 3. Import Peer's Public Key

Use the `key` command to import the other party's public key. This prints a **handshake** (a post-quantum ML-KEM ciphertext) that you send back to your peer:

```
> key BQx8mH... (peer's public key)
Peer public key imported successfully!

Send this handshake to your peer (post-quantum ML-KEM ciphertext):
EnF3a9... (Base64-encoded handshake)

Then import the peer's handshake with: key <their-handshake>
```

### 4. Import Peer's Handshake

Use the same `key` command to import the handshake your peer sent you:

```
> key EmQ1c2... (peer's handshake)
Peer handshake imported successfully!
Secure channel established (hybrid P-256 + ML-KEM-1024). You can now encrypt and decrypt messages.

=== Security Verification ===
Verify these words match on both sides to ensure no MITM attack:
  apple - dragon - forest - mirror - ocean
```

Both parties must confirm that the verification words are identical to rule out a man-in-the-middle attack.

### 5. Send an Encrypted Message

Use the `e` command to encrypt a message:

```
> e Hello, this is a secret message
0 SGVsbG8gV29ybGQ... (encrypted ciphertext)
```

Send the entire output line (number and ciphertext) to the other party.

### 6. Receive and Decrypt a Message

Paste the received ciphertext directly to auto-decrypt:

```
> 0 SGVsbG8gV29ybGQ...
Hello, this is a secret message
```

You can also use the `d` command to decrypt explicitly:

```
> d 0 SGVsbG8gV29ybGQ...
```

## Command Reference

| Command | Description |
|---------|-------------|
| `key <public-key>` / `key <handshake>` | Import peer's public key (prints your handshake), then peer's handshake to establish the secure channel |
| `e <plaintext>` | Encrypt a message |
| `d <number> <ciphertext>` | Decrypt a message |
| `<number> <ciphertext>` | Auto-decrypt (triggered when input starts with a number) |
| `status` | Show session status, message counts, and verification words |
| `help` | Display help information |
| `quit` / `exit` / `q` | Exit the program |

## Usage Details

### Prompt

The prompt displays the most recently received message number:

```
[#3] >
```

This indicates that the last decrypted message had sequence number 3.

### Message Format

Encrypted output follows the format `number prev-chain-length ratchet-key ciphertext`, for example:

```
0 0 BH3k... base64ciphertext...
1 0 BH3k... base64ciphertext...
0 2 BKq9... base64ciphertext...
```

The number starts from 0 within each sending chain and resets when your ratchet key rotates; the second field is the length of your previous chain, which lets the receiver keep keys for messages that are still in transit. Always copy the whole line.

### Forward Secrecy

Each message is encrypted with an independent key. Even if one message key is compromised, other messages remain secure. The tool supports out-of-order and delayed delivery — including messages from an earlier ratchet epoch and messages sent by both sides at the same time — tolerating up to 100 skipped messages per chain (at most 1000 cached in total).

### Verification Words

After establishing a secure channel, both parties will see 5 verification words. Confirm via a trusted channel (phone call, in person, etc.) that both sides see the same words. If they differ, the communication may be under a man-in-the-middle attack -- terminate the session immediately.

### Shortcuts

- Use up/down arrow keys to browse command history
- Press Ctrl+C twice to force quit

## Typical Workflow

```
Alice                                    Bob
─────                                    ───
Start program, get public key A          Start program, get public key B
        ──── public key A ────>
        <──── public key B ────
key <keyB>  → prints handshake HA        key <keyA>  → prints handshake HB
        ──── handshake HA ────>
        <──── handshake HB ────
key <HB>                                 key <HA>
Confirm verification words match         Confirm verification words match
e Hello
        ──── 0 ciphertext ────>
                                         Paste "0 ciphertext" to decrypt
                                         e Got it
        <──── 0 ciphertext ────
Paste "0 ciphertext" to decrypt
```

## Technical Details

- Key exchange: hybrid P-256 ECDH + ML-KEM-1024 (NIST FIPS 203)
- Symmetric encryption: AES-256-GCM
- Key derivation: HKDF-SHA256
- Forward secrecy: Double Ratchet (HKDF symmetric chains + P-256 DH ratchet)
- Verification words: derived from the hybrid master secret

### Post-Quantum Hybrid Handshake

Each public key bundle contains a P-256 ECDH key, a P-256 ratchet key and an ML-KEM-1024 encapsulation key (~2268 Base64 chars). After importing the peer's bundle, each side encapsulates a fresh ML-KEM secret to the peer and sends the ciphertext as its handshake (~2092 chars). The session master secret is

```
HKDF-SHA256(ECDH || ML-KEM_initiator || ML-KEM_responder, info = transcript hash of all bundles and ciphertexts)
```

It stays secret as long as **either** P-256 ECDH **or** ML-KEM-1024 is unbroken: a quantum computer that breaks elliptic curves cannot decrypt recorded traffic ("harvest now, decrypt later"), and a flaw in the newer ML-KEM does not drop security below today's classical level. Since every ratchet key is derived from this master secret, all messages inherit post-quantum confidentiality.

Limitation: the per-reply DH ratchet steps remain classical P-256, so post-compromise recovery (healing after a device's session state is stolen) only holds against a classical attacker.

v0.3 keys are not compatible with v0.2.x; both parties must upgrade.

## Running Tests

```bash
go test -v
```

## License

GNU General Public License v3.0
