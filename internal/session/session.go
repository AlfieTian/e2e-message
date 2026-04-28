package session

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"e2e-message/internal/crypto"
)

// pubKeySize is the byte length of an uncompressed P-256 public key: 0x04 + 32 (x) + 32 (y).
const pubKeySize = 65

// Session represents an E2E encryption session using the Double Ratchet protocol.
//
// Key exchange uses two separate P-256 key pairs per party:
//   - An ECDH key pair for the initial shared secret
//   - A DH ratchet key pair for the Double Ratchet initialisation
//
// The public key shared with the peer is a 130-byte concatenation of both public keys.
// After SetPeerPublicKey is called, both private keys are cleared (ECDH key immediately;
// ratchet key ownership transfers to the Ratchet and is rotated on every reply).
//
// Session is not safe for concurrent use. Encrypt/Decrypt rely on a snapshot/restore
// pattern that assumes a single in-flight operation; callers must serialise access.
type Session struct {
	ecdhPrivKey    *ecdh.PrivateKey // Cleared after ECDH computation
	ecdhPubKey     []byte
	ratchetPrivKey *ecdh.PrivateKey // Ownership transfers to Ratchet after SetPeerPublicKey
	ratchetPubKey  []byte
	ratchet        *crypto.Ratchet
	aesKey         []byte // Derived from ECDH secret; used for verification words
	established    bool
	isInitiator    bool
	lastRecvMsgNum uint32
}

// NewSession creates a new session and generates both key pairs.
func NewSession() (*Session, error) {
	ecdhPriv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDH key pair: %w", err)
	}

	ratchetPriv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ratchet key pair: %w", err)
	}

	return &Session{
		ecdhPrivKey:    ecdhPriv,
		ecdhPubKey:     ecdhPriv.PublicKey().Bytes(),
		ratchetPrivKey: ratchetPriv,
		ratchetPubKey:  ratchetPriv.PublicKey().Bytes(),
	}, nil
}

// GetPublicKeyBase64 returns our combined public key encoded in Base64.
// The combined key is 130 bytes: ECDH pub (65B) || ratchet pub (65B).
func (s *Session) GetPublicKeyBase64() string {
	combined := make([]byte, 2*pubKeySize)
	copy(combined[:pubKeySize], s.ecdhPubKey)
	copy(combined[pubKeySize:], s.ratchetPubKey)
	return base64.StdEncoding.EncodeToString(combined)
}

// SetPeerPublicKey imports the peer's combined public key, computes the shared secrets,
// and initialises the Double Ratchet session.
//
// After this call:
//   - The ECDH private key is cleared (set to nil; GC will reclaim the memory)
//   - The ratchet private key ownership transfers to the Ratchet
func (s *Session) SetPeerPublicKey(base64Key string) error {
	if s.established {
		return fmt.Errorf("session already established")
	}
	if s.ecdhPrivKey == nil || s.ratchetPrivKey == nil {
		return fmt.Errorf("session keys cleared by a prior failed import; create a new session")
	}

	combined, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return fmt.Errorf("invalid Base64 encoding: %w", err)
	}
	if len(combined) != 2*pubKeySize {
		return fmt.Errorf("invalid key length: expected %d bytes, got %d", 2*pubKeySize, len(combined))
	}

	peerECDHPubBytes := combined[:pubKeySize]
	peerRatchetPubBytes := combined[pubKeySize:]

	peerECDHPub, err := crypto.ParsePublicKey(peerECDHPubBytes)
	if err != nil {
		return fmt.Errorf("invalid peer ECDH public key: %w", err)
	}
	peerRatchetPub, err := crypto.ParsePublicKey(peerRatchetPubBytes)
	if err != nil {
		return fmt.Errorf("invalid peer ratchet public key: %w", err)
	}

	// Compute ECDH shared secret and schedule zeroing
	ecdhSecret, err := crypto.ComputeSharedSecret(s.ecdhPrivKey, peerECDHPub)
	if err != nil {
		return fmt.Errorf("failed to compute ECDH shared secret: %w", err)
	}
	defer crypto.ZeroBytes(ecdhSecret)

	// Clear ECDH private key — no longer needed after this point
	s.ecdhPrivKey = nil

	// Compute DH ratchet shared secret and schedule zeroing
	ratchetDH, err := s.ratchetPrivKey.ECDH(peerRatchetPub)
	if err != nil {
		return fmt.Errorf("failed to compute ratchet DH: %w", err)
	}
	defer crypto.ZeroBytes(ratchetDH)

	// Derive the verification key before ecdhSecret is zeroed by the deferred call
	aesKey, err := crypto.DeriveAESKey(ecdhSecret)
	if err != nil {
		return fmt.Errorf("failed to derive verification key: %w", err)
	}

	// Initiator = lexicographically smaller ECDH public key
	isInitiator := string(s.ecdhPubKey) < string(peerECDHPubBytes)

	// Create Double Ratchet session; ratchetPrivKey ownership transfers here
	ratchet, err := crypto.NewRatchet(ecdhSecret, ratchetDH, s.ratchetPrivKey, peerRatchetPubBytes, isInitiator)
	if err != nil {
		crypto.ZeroBytes(aesKey)
		return fmt.Errorf("failed to create ratchet: %w", err)
	}

	// Clear ratchet private key reference from session (Ratchet owns it now)
	s.ratchetPrivKey = nil

	s.aesKey = aesKey
	s.ratchet = ratchet
	s.isInitiator = isInitiator
	s.established = true

	return nil
}

// Encrypt encrypts plaintext using the Double Ratchet.
// Message format: "<msgNum> <ratchetPubB64> <ciphertextB64>"
//
// The ratchet public key and message number are included as GCM additional authenticated
// data (AAD), binding the ciphertext to its exact position in the session. Any attempt
// to replay or reorder ciphertexts causes authentication to fail.
func (s *Session) Encrypt(plaintext string) (string, error) {
	if !s.established {
		return "", fmt.Errorf("session not established: please import peer's public key first")
	}

	msgKey, msgNum, ratchetPub, err := s.ratchet.NextSendKey()
	if err != nil {
		return "", fmt.Errorf("failed to get message key: %w", err)
	}
	defer crypto.ZeroBytes(msgKey)

	aad := buildAAD(ratchetPub, msgNum)
	ciphertext, err := crypto.Encrypt([]byte(plaintext), msgKey, aad)
	if err != nil {
		return "", fmt.Errorf("encryption failed: %w", err)
	}

	return fmt.Sprintf("%d %s %s",
		msgNum,
		base64.StdEncoding.EncodeToString(ratchetPub),
		base64.StdEncoding.EncodeToString(ciphertext),
	), nil
}

// Decrypt decrypts a formatted ciphertext produced by Encrypt.
// Expected format: "<msgNum> <ratchetPubB64> <ciphertextB64>"
func (s *Session) Decrypt(input string) (string, error) {
	if !s.established {
		return "", fmt.Errorf("session not established: please import peer's public key first")
	}

	parts := strings.SplitN(input, " ", 3)
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid format: expected 'msgNum ratchetPubB64 ciphertextB64'")
	}

	msgNumU64, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return "", fmt.Errorf("invalid message number: %w", err)
	}
	msgNum := uint32(msgNumU64)

	ratchetPub, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("invalid ratchet public key encoding: %w", err)
	}
	if len(ratchetPub) != pubKeySize {
		return "", fmt.Errorf("invalid ratchet public key length: expected %d bytes", pubKeySize)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("invalid ciphertext encoding: %w", err)
	}

	snapshot := s.ratchet.Snapshot()
	defer snapshot.Wipe()
	msgKey, err := s.ratchet.GetRecvKey(ratchetPub, msgNum)
	if err != nil {
		s.ratchet.Restore(snapshot)
		return "", fmt.Errorf("failed to get message key: %w", err)
	}
	defer crypto.ZeroBytes(msgKey)

	aad := buildAAD(ratchetPub, msgNum)
	plaintext, err := crypto.Decrypt(ciphertext, msgKey, aad)
	if err != nil {
		s.ratchet.Restore(snapshot)
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	s.lastRecvMsgNum = msgNum
	return string(plaintext), nil
}

// buildAAD constructs the GCM additional authenticated data:
// ratchetPub (65 bytes) || msgNum (4 bytes, big-endian).
// This binds each ciphertext to its ratchet epoch and position, preventing replay.
func buildAAD(ratchetPub []byte, msgNum uint32) []byte {
	aad := make([]byte, len(ratchetPub)+4)
	copy(aad, ratchetPub)
	binary.BigEndian.PutUint32(aad[len(ratchetPub):], msgNum)
	return aad
}

// GetLastRecvMsgNum returns the message number of the last successfully decrypted message.
func (s *Session) GetLastRecvMsgNum() uint32 {
	return s.lastRecvMsgNum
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

// GetVerificationWords returns 5 words derived from the ECDH shared secret.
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
