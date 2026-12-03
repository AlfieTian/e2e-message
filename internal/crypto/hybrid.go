package crypto

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Post-quantum hybrid key agreement.
//
// The handshake combines a classical P-256 ECDH secret with two ML-KEM-1024
// (FIPS 203) shared secrets — one encapsulated by each party to the other's
// encapsulation key. The combined secret stays confidential as long as EITHER
// the elliptic-curve problem OR ML-KEM remains hard, so a future quantum
// computer that breaks ECDH cannot decrypt recorded traffic
// ("harvest now, decrypt later"), and a hypothetical flaw in ML-KEM does not
// weaken the session below today's classical security.

const (
	// KEMPublicKeySize is the byte length of an ML-KEM-1024 encapsulation key.
	KEMPublicKeySize = mlkem.EncapsulationKeySize1024
	// KEMCiphertextSize is the byte length of an ML-KEM-1024 ciphertext.
	KEMCiphertextSize = mlkem.CiphertextSize1024
)

// GenerateKEMKeyPair generates a new ML-KEM-1024 decapsulation key.
func GenerateKEMKeyPair() (*mlkem.DecapsulationKey1024, error) {
	return mlkem.GenerateKey1024()
}

// ParseKEMPublicKey parses an ML-KEM-1024 encapsulation key.
func ParseKEMPublicKey(data []byte) (*mlkem.EncapsulationKey1024, error) {
	return mlkem.NewEncapsulationKey1024(data)
}

// KEMEncapsulate generates a fresh shared secret and the ciphertext that
// transports it to the holder of ek's decapsulation key.
func KEMEncapsulate(ek *mlkem.EncapsulationKey1024) (sharedSecret, ciphertext []byte) {
	return ek.Encapsulate()
}

// KEMDecapsulate recovers the shared secret from a ciphertext. A well-formed
// but tampered ciphertext does not return an error (FIPS 203 implicit
// rejection); it yields a different secret, which surfaces as mismatched
// verification words and failed message authentication.
func KEMDecapsulate(dk *mlkem.DecapsulationKey1024, ciphertext []byte) ([]byte, error) {
	return dk.Decapsulate(ciphertext)
}

// HandshakeTranscript hashes every public value exchanged during the hybrid
// handshake in a role-canonical order, so both parties compute the same value.
// initBundle/respBundle are the initiator's and responder's public bundles;
// initCT/respCT are the ML-KEM ciphertexts produced by the initiator and the
// responder respectively.
func HandshakeTranscript(initBundle, respBundle, initCT, respCT []byte) []byte {
	h := sha256.New()
	h.Write([]byte("e2e-message-hybrid-transcript-v2"))
	for _, part := range [][]byte{initBundle, respBundle, initCT, respCT} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return h.Sum(nil)
}

// DeriveHybridSecret combines the classical ECDH secret with both ML-KEM
// shared secrets into a single 32-byte master secret.
//
// It is a concatenation KDF combiner (as used by hybrid TLS key exchange):
// IKM = ecdhSecret || kemInit || kemResp, with the handshake transcript bound
// into the HKDF info. HKDF-SHA256 remains a secure PRF as long as at least one
// component of its input is unknown to the attacker.
func DeriveHybridSecret(ecdhSecret, kemInit, kemResp, transcript []byte) ([]byte, error) {
	if len(kemInit) != mlkem.SharedKeySize || len(kemResp) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("invalid ML-KEM shared secret length")
	}

	ikm := make([]byte, 0, len(ecdhSecret)+len(kemInit)+len(kemResp))
	ikm = append(ikm, ecdhSecret...)
	ikm = append(ikm, kemInit...)
	ikm = append(ikm, kemResp...)
	defer ZeroBytes(ikm)

	info := append([]byte("e2e-hybrid-p256-mlkem1024"), transcript...)
	hkdfReader := hkdf.New(sha256.New, ikm, protocolSalt[:], info)

	secret := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, secret); err != nil {
		return nil, fmt.Errorf("failed to derive hybrid secret: %w", err)
	}
	return secret, nil
}
