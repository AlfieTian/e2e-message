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

const (
	// defaultMaxSkip bounds how many message keys may be skipped within a single
	// receiving chain, limiting the work a forged header can force.
	defaultMaxSkip = 100
	// maxSkippedKeys bounds the total number of cached skipped message keys across
	// all chains; when full, the oldest entry is evicted.
	maxSkippedKeys = 1000
)

// Header is the per-message plaintext header. It must be authenticated as AEAD
// additional data so that it cannot be modified in transit.
type Header struct {
	RatchetPub []byte // sender's current DH ratchet public key
	PN         uint32 // number of messages in the sender's previous sending chain
	N          uint32 // message number in the sender's current sending chain
}

// skippedKey identifies a cached message key for out-of-order delivery.
// Keyed by ratchet epoch (sender's DH ratchet pub key) and message number.
type skippedKey struct {
	ratchetPub string // raw bytes of sender's ratchet public key
	msgNum     uint32
}

// Ratchet implements the Double Ratchet algorithm, combining:
//   - A symmetric-key ratchet (KDF chain) for per-message key uniqueness and forward secrecy
//   - A Diffie-Hellman ratchet for break-in recovery (post-compromise security)
//
// The root chain advances only when a message carrying a new peer ratchet public key
// arrives: one KDF step derives the new receiving chain from DH(our_key, their_new_key),
// then a fresh key pair is generated and a second KDF step derives the new sending chain.
// Because every root-chain step is triggered by a specific peer key and pairs consecutive
// keys, both parties apply the steps in the same order regardless of message timing, so
// crossing or out-of-order messages cannot desynchronise the session.
type Ratchet struct {
	rootKey         []byte           // Root key; updated on each DH ratchet step
	sendChainKey    []byte           // Symmetric chain key for sending
	recvChainKey    []byte           // Symmetric chain key for receiving; nil until known
	sendRatchetPriv *ecdh.PrivateKey // Our current DH ratchet private key
	sendRatchetPub  []byte           // Our current DH ratchet public key bytes
	recvRatchetPub  []byte           // Peer's current DH ratchet public key bytes; nil until known
	sendMsgNum      uint32           // Message counter in current sending chain (Ns)
	recvMsgNum      uint32           // Message counter in current receiving chain (Nr)
	prevSendCount   uint32           // Length of our previous sending chain (PN)
	skippedKeys     map[skippedKey][]byte
	skippedOrder    []skippedKey // insertion order of skippedKeys, oldest first
	maxSkip         uint32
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
	r.restoreLocked(snapshot)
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
		prevSendCount:   r.prevSendCount,
		skippedKeys:     cloneSkippedKeys(r.skippedKeys),
		skippedOrder:    append([]skippedKey(nil), r.skippedOrder...),
		maxSkip:         r.maxSkip,
	}
}

func (r *Ratchet) restoreLocked(snapshot *Ratchet) {
	r.zeroLocked()
	r.rootKey = cloneBytes(snapshot.rootKey)
	r.sendChainKey = cloneBytes(snapshot.sendChainKey)
	r.recvChainKey = cloneBytes(snapshot.recvChainKey)
	r.sendRatchetPriv = snapshot.sendRatchetPriv
	r.sendRatchetPub = cloneBytes(snapshot.sendRatchetPub)
	r.recvRatchetPub = cloneBytes(snapshot.recvRatchetPub)
	r.sendMsgNum = snapshot.sendMsgNum
	r.recvMsgNum = snapshot.recvMsgNum
	r.prevSendCount = snapshot.prevSendCount
	r.skippedKeys = cloneSkippedKeys(snapshot.skippedKeys)
	r.skippedOrder = append([]skippedKey(nil), snapshot.skippedOrder...)
	r.maxSkip = snapshot.maxSkip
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
// sharedSecret is the handshake master secret (the hybrid ECDH + ML-KEM secret from
// DeriveHybridSecret in production use).
// ratchetDH is DH(our_ratchet_priv, peer_ratchet_pub) = DH(peer_ratchet_priv, our_ratchet_pub).
// ourRatchetPriv is our initial DH ratchet private key (ownership transfers to the Ratchet).
// peerRatchetPub is the peer's initial DH ratchet public key bytes.
// isInitiator must be consistent between both parties (e.g. lexicographically smaller ECDH pub key).
//
// Roles mirror the Signal specification so that the root chain has a single, well-defined
// starting point:
//   - The initiator immediately generates a fresh ratchet key and performs the first sending
//     step against the responder's initial key. It can receive the responder's epoch-0 chain.
//   - The responder keeps its initial key and sends on the epoch-0 chain (derived from the
//     handshake) until the initiator's first message arrives and triggers a full DH step.
//
// Either party may therefore send first.
func NewRatchet(sharedSecret, ratchetDH []byte, ourRatchetPriv *ecdh.PrivateKey, peerRatchetPub []byte, isInitiator bool) (*Ratchet, error) {
	rootKey, chainAB, chainBA, err := DeriveInitialChains(sharedSecret, ratchetDH)
	if err != nil {
		return nil, err
	}
	// chainAB is reserved: the initiator's first sending chain comes from the root chain.
	ZeroBytes(chainAB)

	r := &Ratchet{
		rootKey:     rootKey,
		skippedKeys: make(map[skippedKey][]byte),
		maxSkip:     defaultMaxSkip,
	}

	if !isInitiator {
		r.sendChainKey = chainBA
		r.sendRatchetPriv = ourRatchetPriv
		r.sendRatchetPub = ourRatchetPriv.PublicKey().Bytes()
		return r, nil
	}

	peerPub, err := ParsePublicKey(peerRatchetPub)
	if err != nil {
		ZeroBytes(rootKey)
		ZeroBytes(chainBA)
		return nil, fmt.Errorf("invalid peer ratchet key: %w", err)
	}
	r.recvChainKey = chainBA
	r.recvRatchetPub = cloneBytes(peerRatchetPub)
	if err := r.newSendingChain(peerPub); err != nil {
		r.zeroLocked()
		return nil, err
	}
	return r, nil
}

// NextSendKey returns the message key and header for the next outgoing message.
func (r *Ratchet) NextSendKey() (msgKey []byte, header Header, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	msgKey, newChainKey, err := kdfChain(r.sendChainKey, r.sendMsgNum)
	if err != nil {
		return nil, Header{}, err
	}

	ZeroBytes(r.sendChainKey)
	r.sendChainKey = newChainKey
	header = Header{
		RatchetPub: cloneBytes(r.sendRatchetPub),
		PN:         r.prevSendCount,
		N:          r.sendMsgNum,
	}
	r.sendMsgNum++

	return msgKey, header, nil
}

// GetRecvKey returns the message key for a received message header.
//
// If the header carries a new peer ratchet key, the remaining keys of the current receiving
// chain (up to header.PN) are cached for late messages, and a full DH ratchet step is
// performed. Out-of-order messages within any chain are served from the skipped-key cache.
//
// GetRecvKey is atomic: on error the ratchet state is unchanged. On success the state has
// advanced, so callers must still roll back (Snapshot/Restore) if the message then fails
// authentication.
func (r *Ratchet) GetRecvKey(header Header) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(header.RatchetPub) == 0 {
		return nil, fmt.Errorf("missing ratchet public key")
	}

	// Out-of-order delivery: use (and erase) a cached key.
	sk := skippedKey{ratchetPub: string(header.RatchetPub), msgNum: header.N}
	if key, ok := r.skippedKeys[sk]; ok {
		r.removeSkippedLocked(sk)
		return key, nil
	}

	backup := r.cloneLocked()
	defer backup.zeroLocked()

	key, err := r.recvLocked(header)
	if err != nil {
		r.restoreLocked(backup)
		return nil, err
	}
	return key, nil
}

func (r *Ratchet) recvLocked(header Header) ([]byte, error) {
	if r.recvRatchetPub == nil || string(header.RatchetPub) != string(r.recvRatchetPub) {
		if err := r.skipMessageKeys(header.PN); err != nil {
			return nil, err
		}
		if err := r.dhRatchet(header.RatchetPub); err != nil {
			return nil, err
		}
	}

	if header.N < r.recvMsgNum {
		return nil, fmt.Errorf("message %d already received or too old", header.N)
	}
	if err := r.skipMessageKeys(header.N); err != nil {
		return nil, err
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

// skipMessageKeys advances the receiving chain up to (but not including) message number
// until, caching each skipped message key. Must be called with r.mu held.
func (r *Ratchet) skipMessageKeys(until uint32) error {
	if r.recvChainKey == nil || until <= r.recvMsgNum {
		return nil
	}
	if until-r.recvMsgNum > r.maxSkip {
		return fmt.Errorf("too many skipped messages: %d", until-r.recvMsgNum)
	}

	for r.recvMsgNum < until {
		msgKey, newChainKey, err := kdfChain(r.recvChainKey, r.recvMsgNum)
		if err != nil {
			return err
		}
		r.storeSkippedLocked(skippedKey{ratchetPub: string(r.recvRatchetPub), msgNum: r.recvMsgNum}, msgKey)
		ZeroBytes(r.recvChainKey)
		r.recvChainKey = newChainKey
		r.recvMsgNum++
	}
	return nil
}

func (r *Ratchet) storeSkippedLocked(sk skippedKey, key []byte) {
	for len(r.skippedOrder) >= maxSkippedKeys {
		oldest := r.skippedOrder[0]
		r.skippedOrder = r.skippedOrder[1:]
		ZeroBytes(r.skippedKeys[oldest])
		delete(r.skippedKeys, oldest)
	}
	r.skippedKeys[sk] = key
	r.skippedOrder = append(r.skippedOrder, sk)
}

// removeSkippedLocked removes a cached key without zeroing it (ownership passes to the caller).
func (r *Ratchet) removeSkippedLocked(sk skippedKey) {
	delete(r.skippedKeys, sk)
	for i, k := range r.skippedOrder {
		if k == sk {
			r.skippedOrder = append(r.skippedOrder[:i], r.skippedOrder[i+1:]...)
			break
		}
	}
}

// dhRatchet performs a full DH ratchet step on receipt of a new peer ratchet key:
// a receiving step with our current key, then a sending step with a fresh key.
// Must be called with r.mu held.
func (r *Ratchet) dhRatchet(newPeerPubBytes []byte) error {
	peerPub, err := ParsePublicKey(newPeerPubBytes)
	if err != nil {
		return fmt.Errorf("invalid ratchet public key: %w", err)
	}

	dhOutput, err := r.sendRatchetPriv.ECDH(peerPub)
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
	r.recvRatchetPub = cloneBytes(newPeerPubBytes)
	r.recvMsgNum = 0
	r.prevSendCount = r.sendMsgNum

	return r.newSendingChain(peerPub)
}

// newSendingChain generates a fresh ratchet key pair and derives a new root key and
// sending chain from DH(new_key, peerPub). Must be called with r.mu held.
func (r *Ratchet) newSendingChain(peerPub *ecdh.PublicKey) error {
	newPriv, err := GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate ratchet key: %w", err)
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

// kdfChain derives a message key and the next chain key from the current chain key.
// chainKey is used as the HKDF salt (secret); msgNum is the IKM providing per-message uniqueness.
// Both outputs are independent because they use different info strings.
func kdfChain(chainKey []byte, msgNum uint32) (msgKey []byte, newChainKey []byte, err error) {
	if chainKey == nil {
		return nil, nil, fmt.Errorf("no chain key for this epoch")
	}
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
