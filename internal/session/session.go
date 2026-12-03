package session

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"e2e-message/internal/crypto"
)

const (
	// pubKeySize is the byte length of an uncompressed P-256 public key: 0x04 + 32 (x) + 32 (y).
	pubKeySize = 65

	// Wire-format type tags (first byte of each handshake blob). They double as protocol
	// version markers so that v1 (classical-only) keys are rejected with a clear error.
	bundleTag    byte = 0x02 // public key bundle, protocol v2
	handshakeTag byte = 0x12 // ML-KEM ciphertext, protocol v2

	// bundleSize = tag || ECDH pub || ratchet pub || ML-KEM-1024 encapsulation key.
	bundleSize = 1 + 2*pubKeySize + crypto.KEMPublicKeySize
	// handshakeSize = tag || ML-KEM-1024 ciphertext.
	handshakeSize = 1 + crypto.KEMCiphertextSize
	// legacyV1KeySize is the size of a v0.2.x classical-only combined key.
	legacyV1KeySize = 2 * pubKeySize
)

// Session represents an E2E encryption session using a post-quantum hybrid handshake
// followed by the Double Ratchet protocol.
//
// Handshake (both parties run the same two steps; roles are fixed by comparing ECDH keys):
//
//  1. Exchange public bundles: P-256 ECDH pub || P-256 ratchet pub || ML-KEM-1024 encapsulation key.
//     On importing the peer's bundle (SetPeerPublicKey), each side computes the classical
//     secrets and encapsulates a fresh ML-KEM secret to the peer, producing a handshake
//     ciphertext (GetHandshakeBase64) that must be sent to the peer.
//  2. Exchange handshake ciphertexts. On importing the peer's ciphertext (SetPeerHandshake),
//     each side decapsulates it and derives the master secret
//     HKDF(ECDH || ML-KEM_init || ML-KEM_resp, transcript), which seeds the Double Ratchet.
//
// The master secret is secure if either ECDH (P-256) or ML-KEM-1024 is unbroken, so recorded
// ciphertexts stay confidential against a future quantum adversary. The per-reply DH ratchet
// steps remain classical (P-256); they add post-compromise security on top of the
// post-quantum root key.
//
// Session is not safe for concurrent use. Encrypt/Decrypt rely on a snapshot/restore
// pattern that assumes a single in-flight operation; callers must serialise access.
type Session struct {
	ecdhPrivKey    *ecdh.PrivateKey // Cleared after the peer bundle is imported
	ecdhPubKey     []byte
	ratchetPrivKey *ecdh.PrivateKey // Ownership transfers to Ratchet once established
	ratchetPubKey  []byte
	kemPrivKey     *mlkem.DecapsulationKey1024 // Cleared after the peer handshake is imported
	kemPubKey      []byte

	// Pending handshake state (set by SetPeerPublicKey, wiped by SetPeerHandshake).
	pending        bool
	peerBundle     []byte
	peerRatchetPub []byte
	ownHandshake   []byte // tag || our ML-KEM ciphertext, to be sent to the peer
	ownKEMSecret   []byte
	ecdhSecret     []byte
	ratchetDH      []byte

	ratchet        *crypto.Ratchet
	aesKey         []byte // Derived from the hybrid master secret; used for verification words
	established    bool
	isInitiator    bool
	lastRecvMsgNum uint32
}

// NewSession creates a new session and generates all key pairs.
func NewSession() (*Session, error) {
	ecdhPriv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDH key pair: %w", err)
	}

	ratchetPriv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ratchet key pair: %w", err)
	}

	kemPriv, err := crypto.GenerateKEMKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ML-KEM key pair: %w", err)
	}

	return &Session{
		ecdhPrivKey:    ecdhPriv,
		ecdhPubKey:     ecdhPriv.PublicKey().Bytes(),
		ratchetPrivKey: ratchetPriv,
		ratchetPubKey:  ratchetPriv.PublicKey().Bytes(),
		kemPrivKey:     kemPriv,
		kemPubKey:      kemPriv.EncapsulationKey().Bytes(),
	}, nil
}

// bundle returns our raw public bundle: tag || ECDH pub || ratchet pub || ML-KEM ek.
func (s *Session) bundle() []byte {
	b := make([]byte, 0, bundleSize)
	b = append(b, bundleTag)
	b = append(b, s.ecdhPubKey...)
	b = append(b, s.ratchetPubKey...)
	b = append(b, s.kemPubKey...)
	return b
}

// GetPublicKeyBase64 returns our public bundle encoded in Base64.
func (s *Session) GetPublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.bundle())
}

// GetHandshakeBase64 returns the handshake ciphertext the peer must import, or "" if the
// peer's public bundle has not been imported yet.
func (s *Session) GetHandshakeBase64() string {
	if s.ownHandshake == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(s.ownHandshake)
}

// ImportKey accepts either a peer public bundle or a peer handshake ciphertext, detected
// by its type tag, and dispatches to SetPeerPublicKey or SetPeerHandshake.
// Use IsPending/IsEstablished afterwards to determine which step completed.
func (s *Session) ImportKey(base64Key string) error {
	raw, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return fmt.Errorf("invalid Base64 encoding: %w", err)
	}
	if len(raw) > 0 && raw[0] == handshakeTag {
		return s.SetPeerHandshake(base64Key)
	}
	return s.SetPeerPublicKey(base64Key)
}

// SetPeerPublicKey imports the peer's public bundle (handshake step 1): it computes the
// classical ECDH and ratchet DH secrets and encapsulates a fresh ML-KEM secret to the
// peer. The session becomes pending until the peer's handshake ciphertext is imported.
func (s *Session) SetPeerPublicKey(base64Key string) error {
	if s.established {
		return fmt.Errorf("session already established")
	}
	if s.pending {
		return fmt.Errorf("peer public key already imported; import the peer's handshake to finish")
	}
	if s.ecdhPrivKey == nil || s.ratchetPrivKey == nil || s.kemPrivKey == nil {
		return fmt.Errorf("session keys cleared by a prior failed import; create a new session")
	}

	raw, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return fmt.Errorf("invalid Base64 encoding: %w", err)
	}
	if len(raw) == legacyV1KeySize {
		return fmt.Errorf("peer key uses the legacy classical-only protocol (v0.2.x); ask your peer to upgrade")
	}
	if len(raw) != bundleSize || raw[0] != bundleTag {
		return fmt.Errorf("invalid public key: expected %d-byte v2 bundle, got %d bytes", bundleSize, len(raw))
	}
	own := s.bundle()
	if subtle.ConstantTimeCompare(raw, own) == 1 {
		return fmt.Errorf("that is your own public key; import your peer's key instead")
	}

	body := raw[1:]
	peerECDHPubBytes := body[:pubKeySize]
	peerRatchetPubBytes := body[pubKeySize : 2*pubKeySize]
	peerKEMPubBytes := body[2*pubKeySize:]

	peerECDHPub, err := crypto.ParsePublicKey(peerECDHPubBytes)
	if err != nil {
		return fmt.Errorf("invalid peer ECDH public key: %w", err)
	}
	peerRatchetPub, err := crypto.ParsePublicKey(peerRatchetPubBytes)
	if err != nil {
		return fmt.Errorf("invalid peer ratchet public key: %w", err)
	}
	peerKEMPub, err := crypto.ParseKEMPublicKey(peerKEMPubBytes)
	if err != nil {
		return fmt.Errorf("invalid peer ML-KEM public key: %w", err)
	}

	ecdhSecret, err := crypto.ComputeSharedSecret(s.ecdhPrivKey, peerECDHPub)
	if err != nil {
		return fmt.Errorf("failed to compute ECDH shared secret: %w", err)
	}
	ratchetDH, err := s.ratchetPrivKey.ECDH(peerRatchetPub)
	if err != nil {
		crypto.ZeroBytes(ecdhSecret)
		return fmt.Errorf("failed to compute ratchet DH: %w", err)
	}

	kemSecret, kemCT := crypto.KEMEncapsulate(peerKEMPub)

	handshake := make([]byte, 0, handshakeSize)
	handshake = append(handshake, handshakeTag)
	handshake = append(handshake, kemCT...)

	// Commit: nothing below can fail.
	s.ecdhPrivKey = nil // no longer needed
	s.peerBundle = append([]byte(nil), raw...)
	s.peerRatchetPub = append([]byte(nil), peerRatchetPubBytes...)
	s.ecdhSecret = ecdhSecret
	s.ratchetDH = ratchetDH
	s.ownKEMSecret = kemSecret
	s.ownHandshake = handshake
	// Initiator = lexicographically smaller ECDH public key
	s.isInitiator = string(s.ecdhPubKey) < string(peerECDHPubBytes)
	s.pending = true

	return nil
}

// SetPeerHandshake imports the peer's ML-KEM handshake ciphertext (handshake step 2),
// derives the hybrid master secret and initialises the Double Ratchet.
//
// After this call the ECDH secret, ML-KEM secrets and the ML-KEM decapsulation key are
// cleared, and the ratchet private key ownership transfers to the Ratchet.
func (s *Session) SetPeerHandshake(base64Handshake string) error {
	if s.established {
		return fmt.Errorf("session already established")
	}
	if !s.pending {
		return fmt.Errorf("import the peer's public key before their handshake")
	}

	raw, err := base64.StdEncoding.DecodeString(base64Handshake)
	if err != nil {
		return fmt.Errorf("invalid Base64 encoding: %w", err)
	}
	if len(raw) != handshakeSize || raw[0] != handshakeTag {
		return fmt.Errorf("invalid handshake: expected %d bytes, got %d", handshakeSize, len(raw))
	}
	if subtle.ConstantTimeCompare(raw, s.ownHandshake) == 1 {
		return fmt.Errorf("that is your own handshake; import your peer's handshake instead")
	}

	peerKEMSecret, err := crypto.KEMDecapsulate(s.kemPrivKey, raw[1:])
	if err != nil {
		return fmt.Errorf("ML-KEM decapsulation failed: %w", err)
	}
	defer crypto.ZeroBytes(peerKEMSecret)

	// Arrange every input in role-canonical (initiator, responder) order.
	ownBundle := s.bundle()
	initBundle, respBundle := ownBundle, s.peerBundle
	initCT, respCT := s.ownHandshake, raw
	initSS, respSS := s.ownKEMSecret, peerKEMSecret
	if !s.isInitiator {
		initBundle, respBundle = respBundle, initBundle
		initCT, respCT = respCT, initCT
		initSS, respSS = respSS, initSS
	}

	transcript := crypto.HandshakeTranscript(initBundle, respBundle, initCT, respCT)
	master, err := crypto.DeriveHybridSecret(s.ecdhSecret, initSS, respSS, transcript)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(master)

	aesKey, err := crypto.DeriveAESKey(master)
	if err != nil {
		return fmt.Errorf("failed to derive verification key: %w", err)
	}

	ratchet, err := crypto.NewRatchet(master, s.ratchetDH, s.ratchetPrivKey, s.peerRatchetPub, s.isInitiator)
	if err != nil {
		crypto.ZeroBytes(aesKey)
		return fmt.Errorf("failed to create ratchet: %w", err)
	}

	// Commit and wipe handshake secrets.
	crypto.ZeroBytes(s.ecdhSecret)
	crypto.ZeroBytes(s.ratchetDH)
	crypto.ZeroBytes(s.ownKEMSecret)
	s.ecdhSecret, s.ratchetDH, s.ownKEMSecret = nil, nil, nil
	s.kemPrivKey = nil
	s.ratchetPrivKey = nil // Ratchet owns it now
	s.peerBundle, s.peerRatchetPub = nil, nil
	s.pending = false

	s.aesKey = aesKey
	s.ratchet = ratchet
	s.established = true

	return nil
}

// Encrypt encrypts plaintext using the Double Ratchet.
// Message format: "<msgNum> <prevChainLen> <ratchetPubB64> <ciphertextB64>"
//
// The whole header (ratchet public key, previous chain length and message number) is
// included as GCM additional authenticated data (AAD), binding the ciphertext to its exact
// position in the session. Any attempt to replay, reorder or edit headers causes
// authentication to fail.
func (s *Session) Encrypt(plaintext string) (string, error) {
	if !s.established {
		return "", fmt.Errorf("session not established: complete the key exchange first")
	}

	msgKey, header, err := s.ratchet.NextSendKey()
	if err != nil {
		return "", fmt.Errorf("failed to get message key: %w", err)
	}
	defer crypto.ZeroBytes(msgKey)

	ciphertext, err := crypto.Encrypt([]byte(plaintext), msgKey, buildAAD(header))
	if err != nil {
		return "", fmt.Errorf("encryption failed: %w", err)
	}

	return fmt.Sprintf("%d %d %s %s",
		header.N,
		header.PN,
		base64.StdEncoding.EncodeToString(header.RatchetPub),
		base64.StdEncoding.EncodeToString(ciphertext),
	), nil
}

// Decrypt decrypts a formatted ciphertext produced by Encrypt.
// Expected format: "<msgNum> <prevChainLen> <ratchetPubB64> <ciphertextB64>"
func (s *Session) Decrypt(input string) (string, error) {
	if !s.established {
		return "", fmt.Errorf("session not established: complete the key exchange first")
	}

	parts := strings.Fields(input)
	if len(parts) != 4 {
		return "", fmt.Errorf("invalid format: expected 'msgNum prevChainLen ratchetPubB64 ciphertextB64'")
	}

	msgNum, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return "", fmt.Errorf("invalid message number: %w", err)
	}
	prevChainLen, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return "", fmt.Errorf("invalid previous chain length: %w", err)
	}

	ratchetPub, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("invalid ratchet public key encoding: %w", err)
	}
	if len(ratchetPub) != pubKeySize {
		return "", fmt.Errorf("invalid ratchet public key length: expected %d bytes", pubKeySize)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return "", fmt.Errorf("invalid ciphertext encoding: %w", err)
	}

	header := crypto.Header{RatchetPub: ratchetPub, PN: uint32(prevChainLen), N: uint32(msgNum)}

	snapshot := s.ratchet.Snapshot()
	defer snapshot.Wipe()
	msgKey, err := s.ratchet.GetRecvKey(header)
	if err != nil {
		return "", fmt.Errorf("failed to get message key: %w", err)
	}
	defer crypto.ZeroBytes(msgKey)

	plaintext, err := crypto.Decrypt(ciphertext, msgKey, buildAAD(header))
	if err != nil {
		s.ratchet.Restore(snapshot)
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	s.lastRecvMsgNum = header.N
	return string(plaintext), nil
}

// buildAAD constructs the GCM additional authenticated data:
// ratchetPub (65 bytes) || PN (4 bytes, big-endian) || N (4 bytes, big-endian).
// This binds each ciphertext to its ratchet epoch and position, preventing replay.
func buildAAD(h crypto.Header) []byte {
	aad := make([]byte, len(h.RatchetPub)+8)
	copy(aad, h.RatchetPub)
	binary.BigEndian.PutUint32(aad[len(h.RatchetPub):], h.PN)
	binary.BigEndian.PutUint32(aad[len(h.RatchetPub)+4:], h.N)
	return aad
}

// GetLastRecvMsgNum returns the message number of the last successfully decrypted message.
func (s *Session) GetLastRecvMsgNum() uint32 {
	return s.lastRecvMsgNum
}

// IsPending reports whether the peer's public key has been imported and the session is
// waiting for the peer's handshake ciphertext.
func (s *Session) IsPending() bool {
	return s.pending
}

// IsEstablished returns whether the session has been established.
func (s *Session) IsEstablished() bool {
	return s.established
}

// GetPublicKeyECDHBase64 returns our ECDH-only public key (first 65 bytes of the combined key).
// This is the same key displayed at startup; the combined key includes the ratchet pub.
func (s *Session) GetPeerPublicKeyBase64() string {
	// We don't store peer pub key separately; return empty string if not established
	return ""
}

// GetVerificationWords returns 5 words derived from the hybrid (ECDH + ML-KEM) master secret.
// Both parties see the same words if and only if no MITM attack occurred.
func (s *Session) GetVerificationWords() []string {
	if !s.established || s.aesKey == nil {
		return nil
	}
	return crypto.GenerateVerificationWords(s.aesKey)
}

// GetMessageStats returns the current send/receive message counts.
func (s *Session) GetMessageStats() (send, recv uint32) {
	if s.ratchet == nil {
		return 0, 0
	}
	return s.ratchet.GetSendMsgNum(), s.ratchet.GetRecvMsgNum()
}
