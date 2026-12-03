package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// protocolSalt is a fixed, domain-specific HKDF salt derived from the protocol identifier.
// Using a non-nil salt strengthens key derivation against cross-protocol attacks.
// v2 = hybrid P-256 + ML-KEM-1024 handshake; v1 (classical-only) keys are incompatible.
var protocolSalt = sha256.Sum256([]byte("e2e-message-protocol-v2"))

// GenerateKeyPair generates a new ECDH key pair using P-256 curve.
func GenerateKeyPair() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

// ComputeSharedSecret computes the ECDH shared secret.
func ComputeSharedSecret(privateKey *ecdh.PrivateKey, peerPublicKey *ecdh.PublicKey) ([]byte, error) {
	return privateKey.ECDH(peerPublicKey)
}

// DeriveAESKey derives a 32-byte AES key from the shared secret using HKDF-SHA256.
// Used for generating verification words only.
func DeriveAESKey(sharedSecret []byte) ([]byte, error) {
	hkdfReader := hkdf.New(sha256.New, sharedSecret, protocolSalt[:], []byte("e2e-message-aes-key"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive AES key: %w", err)
	}
	return aesKey, nil
}

// DeriveInitialChains derives three independent 32-byte values (rootKey, chainAB, chainBA)
// from both the handshake master secret and the DH ratchet shared secret.
// ecdhSecret is the hybrid (ECDH + ML-KEM) master secret from DeriveHybridSecret, so the
// root key — and every chain derived from it — inherits post-quantum confidentiality.
// chainAB is the initiator→responder chain; chainBA is the responder→initiator chain.
func DeriveInitialChains(ecdhSecret, ratchetDH []byte) (rootKey, chainAB, chainBA []byte, err error) {
	ikm := make([]byte, len(ecdhSecret)+len(ratchetDH))
	copy(ikm, ecdhSecret)
	copy(ikm[len(ecdhSecret):], ratchetDH)
	defer ZeroBytes(ikm)

	hkdfReader := hkdf.New(sha256.New, ikm, protocolSalt[:], []byte("e2e-init-chains"))

	rootKey = make([]byte, 32)
	chainAB = make([]byte, 32)
	chainBA = make([]byte, 32)

	if _, err = io.ReadFull(hkdfReader, rootKey); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to derive root key: %w", err)
	}
	if _, err = io.ReadFull(hkdfReader, chainAB); err != nil {
		ZeroBytes(rootKey)
		return nil, nil, nil, fmt.Errorf("failed to derive chain AB: %w", err)
	}
	if _, err = io.ReadFull(hkdfReader, chainBA); err != nil {
		ZeroBytes(rootKey)
		ZeroBytes(chainAB)
		return nil, nil, nil, fmt.Errorf("failed to derive chain BA: %w", err)
	}

	return rootKey, chainAB, chainBA, nil
}

// KDF_RK performs one Diffie-Hellman ratchet step (root KDF).
// Uses rootKey as the HKDF salt and dhOutput as the IKM, matching the Signal spec.
// Returns (newRootKey, newChainKey).
func KDF_RK(rootKey, dhOutput []byte) ([]byte, []byte, error) {
	hkdfReader := hkdf.New(sha256.New, dhOutput, rootKey, []byte("e2e-ratchet-root"))

	newRootKey := make([]byte, 32)
	newChainKey := make([]byte, 32)

	if _, err := io.ReadFull(hkdfReader, newRootKey); err != nil {
		return nil, nil, fmt.Errorf("failed to derive new root key: %w", err)
	}
	if _, err := io.ReadFull(hkdfReader, newChainKey); err != nil {
		ZeroBytes(newRootKey)
		return nil, nil, fmt.Errorf("failed to derive new chain key: %w", err)
	}

	return newRootKey, newChainKey, nil
}

// ParsePublicKey parses a P-256 public key from uncompressed bytes.
func ParsePublicKey(data []byte) (*ecdh.PublicKey, error) {
	return ecdh.P256().NewPublicKey(data)
}

// ZeroBytes overwrites a byte slice with zeros to scrub sensitive key material from memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
