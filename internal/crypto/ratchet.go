package crypto

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// skippedKey identifies a cached message key for out-of-order delivery.
// Keyed by ratchet epoch (sender's current DH ratchet pub key) and message number.
type skippedKey struct {
	ratchetPub string // raw bytes of sender's ratchet public key
	msgNum     uint32
}

// Ratchet implements the Double Ratchet algorithm, combining:
//   - A symmetric-key ratchet (KDF chain) for per-message key uniqueness and forward secrecy
//   - A Diffie-Hellman ratchet for break-in recovery (post-compromise security)
//
// After any message is received, the next send triggers a DH ratchet step: a fresh
// ephemeral key pair is generated, and new root/send chain keys are derived from
// DH(our_new_key, peer_current_key). This ensures that compromise of the current
// session state cannot decrypt future messages once the peer responds.
type Ratchet struct {
	rootKey         []byte           // Root key; updated on each DH ratchet step
	sendChainKey    []byte           // Symmetric chain key for sending
	recvChainKey    []byte           // Symmetric chain key for receiving
	sendRatchetPriv *ecdh.PrivateKey // Our current DH ratchet private key
	sendRatchetPub  []byte           // Our current DH ratchet public key bytes
	recvRatchetPub  []byte           // Peer's latest DH ratchet public key bytes
	sendMsgNum      uint32           // Message counter in current sending chain
	recvMsgNum      uint32           // Message counter in current receiving chain
	skippedKeys     map[skippedKey][]byte
	maxSkip         uint32
	needsDHStep     bool // set after any successful receive; triggers DH step on next send
	mu              sync.Mutex
}

// Snapshot returns a deep copy of the ratchet state that can be restored if a
// speculative receive operation later fails authentication.
func (r *Ratchet) Snapshot() *Ratchet {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.cloneLocked()
}

// Restore replaces the current ratchet state with a previously captured
// snapshot. It is intended for rolling back failed authenticated decryptions.
func (r *Ratchet) Restore(snapshot *Ratchet) {
	if snapshot == nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.zeroLocked()
	r.rootKey = cloneBytes(snapshot.rootKey)
	r.sendChainKey = cloneBytes(snapshot.sendChainKey)
	r.recvChainKey = cloneBytes(snapshot.recvChainKey)
	r.sendRatchetPriv = snapshot.sendRatchetPriv
	r.sendRatchetPub = cloneBytes(snapshot.sendRatchetPub)
	r.recvRatchetPub = cloneBytes(snapshot.recvRatchetPub)
	r.sendMsgNum = snapshot.sendMsgNum
	r.recvMsgNum = snapshot.recvMsgNum
	r.skippedKeys = cloneSkippedKeys(snapshot.skippedKeys)
	r.maxSkip = snapshot.maxSkip
	r.needsDHStep = snapshot.needsDHStep
}

// Wipe clears byte slices held by this ratchet copy. It does not destroy the
// ecdh.PrivateKey pointer because Go does not expose mutable key bytes.
func (r *Ratchet) Wipe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zeroLocked()
}

func (r *Ratchet) cloneLocked() *Ratchet {
	return &Ratchet{
		rootKey:         cloneBytes(r.rootKey),
		sendChainKey:    cloneBytes(r.sendChainKey),
		recvChainKey:    cloneBytes(r.recvChainKey),
		sendRatchetPriv: r.sendRatchetPriv,
		sendRatchetPub:  cloneBytes(r.sendRatchetPub),
		recvRatchetPub:  cloneBytes(r.recvRatchetPub),
		sendMsgNum:      r.sendMsgNum,
		recvMsgNum:      r.recvMsgNum,
		skippedKeys:     cloneSkippedKeys(r.skippedKeys),
		maxSkip:         r.maxSkip,
		needsDHStep:     r.needsDHStep,
	}
}

func (r *Ratchet) zeroLocked() {
	ZeroBytes(r.rootKey)
	ZeroBytes(r.sendChainKey)
	ZeroBytes(r.recvChainKey)
	ZeroBytes(r.sendRatchetPub)
	ZeroBytes(r.recvRatchetPub)
	for _, key := range r.skippedKeys {
		ZeroBytes(key)
	}
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneSkippedKeys(in map[skippedKey][]byte) map[skippedKey][]byte {
	out := make(map[skippedKey][]byte, len(in))
	for key, value := range in {
		out[key] = cloneBytes(value)
	}
	return out
}

// NewRatchet creates a Double Ratchet session.
//
// ecdhSecret is the handshake master secret (the hybrid ECDH + ML-KEM secret from
// DeriveHybridSecret in production use).
// ratchetDH is DH(our_ratchet_priv, peer_ratchet_pub) = DH(peer_ratchet_priv, our_ratchet_pub).
// sendRatchetPriv is our initial DH ratchet private key (ownership transfers to the Ratchet).
// peerRatchetPub is the peer's initial DH ratchet public key bytes.
// isInitiator must be consistent between both parties (e.g. lexicographically smaller ECDH pub key).
func NewRatchet(ecdhSecret, ratchetDH []byte, sendRatchetPriv *ecdh.PrivateKey, peerRatchetPub []byte, isInitiator bool) (*Ratchet, error) {
	rootKey, chainAB, chainBA, err := DeriveInitialChains(ecdhSecret, ratchetDH)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(chainAB)
	defer ZeroBytes(chainBA)

	sendChain := make([]byte, 32)
	recvChain := make([]byte, 32)
	if isInitiator {
		copy(sendChain, chainAB)
		copy(recvChain, chainBA)
	} else {
		copy(sendChain, chainBA)
		copy(recvChain, chainAB)
	}

	peerPub := make([]byte, len(peerRatchetPub))
	copy(peerPub, peerRatchetPub)

	return &Ratchet{
		rootKey:         rootKey,
		sendChainKey:    sendChain,
		recvChainKey:    recvChain,
		sendRatchetPriv: sendRatchetPriv,
		sendRatchetPub:  sendRatchetPriv.PublicKey().Bytes(),
		recvRatchetPub:  peerPub,
		skippedKeys:     make(map[skippedKey][]byte),
		maxSkip:         100,
	}, nil
}

// NextSendKey returns the message key, message number, and current DH ratchet public key
// for the next outgoing message.
//
// If needsDHStep is set (i.e. we have received at least one message since the last send),
// a DH ratchet step is performed first: a new ephemeral key pair is generated, and the
// root + send chain keys are refreshed. This provides break-in recovery.
func (r *Ratchet) NextSendKey() (msgKey []byte, msgNum uint32, ratchetPub []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.needsDHStep {
		if err = r.dhRatchetStepSend(); err != nil {
			return nil, 0, nil, fmt.Errorf("DH ratchet step failed: %w", err)
		}
		r.needsDHStep = false
	}

	msgKey, newChainKey, err := kdfChain(r.sendChainKey, r.sendMsgNum)
	if err != nil {
		return nil, 0, nil, err
	}

	ZeroBytes(r.sendChainKey)
	r.sendChainKey = newChainKey
	msgNum = r.sendMsgNum
	r.sendMsgNum++

	ratchetPub = make([]byte, len(r.sendRatchetPub))
	copy(ratchetPub, r.sendRatchetPub)

	return msgKey, msgNum, ratchetPub, nil
}

// dhRatchetStepSend generates a new DH ratchet key pair and derives fresh root + send chain keys.
// Must be called with r.mu held.
func (r *Ratchet) dhRatchetStepSend() error {
	newPriv, err := GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate ratchet key: %w", err)
	}

	peerPub, err := ParsePublicKey(r.recvRatchetPub)
	if err != nil {
		return fmt.Errorf("invalid peer ratchet key: %w", err)
	}

	dhOutput, err := newPriv.ECDH(peerPub)
	if err != nil {
		return fmt.Errorf("DH computation failed: %w", err)
	}
	defer ZeroBytes(dhOutput)

	newRootKey, newSendChain, err := KDF_RK(r.rootKey, dhOutput)
	if err != nil {
		return err
	}

	ZeroBytes(r.rootKey)
	ZeroBytes(r.sendChainKey)
	r.rootKey = newRootKey
	r.sendChainKey = newSendChain
	r.sendRatchetPriv = newPriv
	r.sendRatchetPub = newPriv.PublicKey().Bytes()
	r.sendMsgNum = 0

	return nil
}

// GetRecvKey returns the message key for a received message.
// If ratchetPubBytes differs from the stored peer ratchet pub key, a DH ratchet step is
// performed to derive a new receive chain (break-in recovery on receipt of new DH key).
// Handles out-of-order delivery within the current ratchet epoch.
func (r *Ratchet) GetRecvKey(ratchetPubBytes []byte, msgNum uint32) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	ratchetPubStr := string(ratchetPubBytes)

	// Check skipped keys cache (handles out-of-order delivery within an epoch)
	sk := skippedKey{ratchetPub: ratchetPubStr, msgNum: msgNum}
	if key, ok := r.skippedKeys[sk]; ok {
		// Zero and remove the cached entry; return the key to the caller for use then zeroing
		keyCopy := make([]byte, len(key))
		copy(keyCopy, key)
		ZeroBytes(key)
		delete(r.skippedKeys, sk)
		r.needsDHStep = true
		return keyCopy, nil
	}

	// New DH ratchet epoch: perform DH ratchet step to derive the new receive chain
	if ratchetPubStr != string(r.recvRatchetPub) {
		if err := r.dhRatchetStepRecv(ratchetPubBytes); err != nil {
			return nil, err
		}
	}

	key, err := r.skipAndGet(ratchetPubStr, msgNum)
	if err != nil {
		return nil, err
	}

	r.needsDHStep = true
	return key, nil
}

// dhRatchetStepRecv derives a new receive chain key using the peer's new DH ratchet key.
// Must be called with r.mu held.
func (r *Ratchet) dhRatchetStepRecv(newPeerPubBytes []byte) error {
	newPeerPub, err := ParsePublicKey(newPeerPubBytes)
	if err != nil {
		return fmt.Errorf("invalid ratchet public key: %w", err)
	}

	dhOutput, err := r.sendRatchetPriv.ECDH(newPeerPub)
	if err != nil {
		return fmt.Errorf("DH computation failed: %w", err)
	}
	defer ZeroBytes(dhOutput)

	newRootKey, newRecvChain, err := KDF_RK(r.rootKey, dhOutput)
	if err != nil {
		return err
	}

	ZeroBytes(r.rootKey)
	ZeroBytes(r.recvChainKey)
	r.rootKey = newRootKey
	r.recvChainKey = newRecvChain
	r.recvRatchetPub = make([]byte, len(newPeerPubBytes))
	copy(r.recvRatchetPub, newPeerPubBytes)
	r.recvMsgNum = 0

	return nil
}

// skipAndGet advances the receive chain to msgNum, caching intermediate keys for later
// out-of-order delivery. Must be called with r.mu held.
func (r *Ratchet) skipAndGet(ratchetPubStr string, msgNum uint32) ([]byte, error) {
	if msgNum < r.recvMsgNum {
		return nil, fmt.Errorf("message %d already received or too old", msgNum)
	}
	if msgNum-r.recvMsgNum > r.maxSkip {
		return nil, fmt.Errorf("too many skipped messages: %d", msgNum-r.recvMsgNum)
	}

	for r.recvMsgNum < msgNum {
		skipKey, newChainKey, err := kdfChain(r.recvChainKey, r.recvMsgNum)
		if err != nil {
			return nil, err
		}
		r.skippedKeys[skippedKey{ratchetPub: ratchetPubStr, msgNum: r.recvMsgNum}] = skipKey
		ZeroBytes(r.recvChainKey)
		r.recvChainKey = newChainKey
		r.recvMsgNum++
	}

	msgKey, newChainKey, err := kdfChain(r.recvChainKey, r.recvMsgNum)
	if err != nil {
		return nil, err
	}
	ZeroBytes(r.recvChainKey)
	r.recvChainKey = newChainKey
	r.recvMsgNum++

	return msgKey, nil
}

// kdfChain derives a message key and the next chain key from the current chain key.
// chainKey is used as the HKDF salt (secret); msgNum is the IKM providing per-message uniqueness.
// Both outputs are independent because they use different info strings.
func kdfChain(chainKey []byte, msgNum uint32) (msgKey []byte, newChainKey []byte, err error) {
	msgNumBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgNumBytes, msgNum)

	hkdfReader := hkdf.New(sha256.New, msgNumBytes, chainKey, []byte("e2e-msg-key"))
	msgKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdfReader, msgKey); err != nil {
		return nil, nil, fmt.Errorf("failed to derive message key: %w", err)
	}

	hkdfReader = hkdf.New(sha256.New, msgNumBytes, chainKey, []byte("e2e-chain-key"))
	newChainKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdfReader, newChainKey); err != nil {
		ZeroBytes(msgKey)
		return nil, nil, fmt.Errorf("failed to derive next chain key: %w", err)
	}

	return msgKey, newChainKey, nil
}

// GetSendMsgNum returns the current send message number.
func (r *Ratchet) GetSendMsgNum() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sendMsgNum
}

// GetRecvMsgNum returns the current receive message number.
func (r *Ratchet) GetRecvMsgNum() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.recvMsgNum
}
