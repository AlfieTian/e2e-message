package main

import (
	"encoding/base64"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"e2e-message/internal/crypto"
	"e2e-message/internal/session"
)

func TestECDHKeyExchange(t *testing.T) {
	keyA, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair A: %v", err)
	}

	keyB, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair B: %v", err)
	}

	sharedA, err := crypto.ComputeSharedSecret(keyA, keyB.PublicKey())
	if err != nil {
		t.Fatalf("Failed to compute shared secret A: %v", err)
	}

	sharedB, err := crypto.ComputeSharedSecret(keyB, keyA.PublicKey())
	if err != nil {
		t.Fatalf("Failed to compute shared secret B: %v", err)
	}

	if string(sharedA) != string(sharedB) {
		t.Error("Shared secrets do not match")
	}
}

func TestAESEncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	plaintext := []byte("Hello, World! This is a test message.")
	aad := []byte("test-session-context")

	ciphertext, err := crypto.Encrypt(plaintext, key, aad)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	decrypted, err := crypto.Decrypt(ciphertext, key, aad)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("Decrypted text doesn't match: got %q, want %q", decrypted, plaintext)
	}
}

func TestAESWrongAADFails(t *testing.T) {
	key := make([]byte, 32)
	plaintext := []byte("secret")
	aad := []byte("correct-context")

	ciphertext, err := crypto.Encrypt(plaintext, key, aad)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	_, err = crypto.Decrypt(ciphertext, key, []byte("wrong-context"))
	if err == nil {
		t.Error("Expected decryption to fail with wrong AAD")
	}
}

// newTestRatchetPair creates a matched Alice/Bob ratchet pair for testing.
func newTestRatchetPair(t *testing.T) (alice, bob *crypto.Ratchet) {
	t.Helper()

	aliceECDH, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bobECDH, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	aliceRatchet, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bobRatchet, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	ecdhSecret, err := crypto.ComputeSharedSecret(aliceECDH, bobECDH.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ratchetDH, err := aliceRatchet.ECDH(bobRatchet.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	alice, err = crypto.NewRatchet(ecdhSecret, ratchetDH, aliceRatchet, bobRatchet.PublicKey().Bytes(), true)
	if err != nil {
		t.Fatalf("Failed to create Alice's ratchet: %v", err)
	}

	bob, err = crypto.NewRatchet(ecdhSecret, ratchetDH, bobRatchet, aliceRatchet.PublicKey().Bytes(), false)
	if err != nil {
		t.Fatalf("Failed to create Bob's ratchet: %v", err)
	}

	return alice, bob
}

func TestRatchetForwardSecrecy(t *testing.T) {
	alice, bob := newTestRatchetPair(t)

	// Alice sends 3 messages
	var aliceKeys [][]byte
	var headers []crypto.Header

	for i := 0; i < 3; i++ {
		key, h, err := alice.NextSendKey()
		if err != nil {
			t.Fatalf("Failed to get send key %d: %v", i, err)
		}
		aliceKeys = append(aliceKeys, key)
		headers = append(headers, h)
	}

	// All keys must be different (forward secrecy)
	for i := 0; i < len(aliceKeys); i++ {
		for j := i + 1; j < len(aliceKeys); j++ {
			if string(aliceKeys[i]) == string(aliceKeys[j]) {
				t.Errorf("Keys %d and %d are the same, violates forward secrecy", i, j)
			}
		}
	}

	// Bob receives in order
	for i := 0; i < 3; i++ {
		key, err := bob.GetRecvKey(headers[i])
		if err != nil {
			t.Fatalf("Failed to get recv key %d: %v", i, err)
		}
		if string(key) != string(aliceKeys[i]) {
			t.Errorf("Key mismatch for message %d", i)
		}
	}
}

func TestRatchetOutOfOrder(t *testing.T) {
	alice, bob := newTestRatchetPair(t)

	var keys [][]byte
	var headers []crypto.Header
	for i := 0; i < 3; i++ {
		k, h, err := alice.NextSendKey()
		if err != nil {
			t.Fatal(err)
		}
		keys, headers = append(keys, k), append(headers, h)
	}

	// Bob receives out of order: 2, 0, 1
	for _, i := range []int{2, 0, 1} {
		got, err := bob.GetRecvKey(headers[i])
		if err != nil {
			t.Fatalf("Failed to receive message %d: %v", i, err)
		}
		if string(got) != string(keys[i]) {
			t.Errorf("Key mismatch for message %d", i)
		}
	}
}

// Either party may send first: the responder uses the epoch-0 chain.
func TestRatchetResponderSendsFirst(t *testing.T) {
	alice, bob := newTestRatchetPair(t) // alice = initiator

	k, h, err := bob.NextSendKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := alice.GetRecvKey(h)
	if err != nil {
		t.Fatalf("initiator failed to receive responder's first message: %v", err)
	}
	if string(got) != string(k) {
		t.Fatal("key mismatch for responder-first message")
	}
}

func TestRatchetDHStepOnReply(t *testing.T) {
	alice, bob := newTestRatchetPair(t)

	aliceKey0, aliceH0, err := alice.NextSendKey()
	if err != nil {
		t.Fatalf("Alice NextSendKey: %v", err)
	}

	// Bob receives Alice's msg 0 (new peer key: full DH ratchet step)
	bobRecvKey0, err := bob.GetRecvKey(aliceH0)
	if err != nil {
		t.Fatalf("Bob GetRecvKey: %v", err)
	}
	if string(bobRecvKey0) != string(aliceKey0) {
		t.Error("Bob recv key 0 != Alice send key 0")
	}

	bobKey0, bobH0, err := bob.NextSendKey()
	if err != nil {
		t.Fatalf("Bob NextSendKey: %v", err)
	}

	// Alice receives Bob's reply (new peer key: full DH ratchet step)
	aliceRecvKey0, err := alice.GetRecvKey(bobH0)
	if err != nil {
		t.Fatalf("Alice GetRecvKey: %v", err)
	}
	if string(aliceRecvKey0) != string(bobKey0) {
		t.Error("Alice recv key != Bob send key")
	}

	aliceKey1, aliceH1, err := alice.NextSendKey()
	if err != nil {
		t.Fatalf("Alice NextSendKey 2: %v", err)
	}

	// Alice's ratchet pub must have rotated after receiving Bob's new key
	if string(aliceH1.RatchetPub) == string(aliceH0.RatchetPub) {
		t.Error("Alice ratchet key did not rotate after DH step")
	}
	if aliceH1.PN != 1 || aliceH1.N != 0 {
		t.Errorf("unexpected header after DH step: PN=%d N=%d", aliceH1.PN, aliceH1.N)
	}

	bobRecvKey1, err := bob.GetRecvKey(aliceH1)
	if err != nil {
		t.Fatalf("Bob GetRecvKey epoch 2: %v", err)
	}
	if string(bobRecvKey1) != string(aliceKey1) {
		t.Error("Bob recv key epoch 2 != Alice send key epoch 2")
	}
}

// completeHandshake runs both steps of the hybrid handshake between two fresh sessions.
func completeHandshake(t *testing.T, alice, bob *session.Session) {
	t.Helper()
	if err := alice.ImportKey(bob.GetPublicKeyBase64()); err != nil {
		t.Fatalf("Alice failed to import Bob's key: %v", err)
	}
	if err := bob.ImportKey(alice.GetPublicKeyBase64()); err != nil {
		t.Fatalf("Bob failed to import Alice's key: %v", err)
	}
	if err := alice.ImportKey(bob.GetHandshakeBase64()); err != nil {
		t.Fatalf("Alice failed to import Bob's handshake: %v", err)
	}
	if err := bob.ImportKey(alice.GetHandshakeBase64()); err != nil {
		t.Fatalf("Bob failed to import Alice's handshake: %v", err)
	}
	if !alice.IsEstablished() || !bob.IsEstablished() {
		t.Fatal("Sessions not established after handshake")
	}
}

func newEstablishedPair(t *testing.T) (alice, bob *session.Session) {
	t.Helper()
	var err error
	if alice, err = session.NewSession(); err != nil {
		t.Fatal(err)
	}
	if bob, err = session.NewSession(); err != nil {
		t.Fatal(err)
	}
	completeHandshake(t, alice, bob)
	return alice, bob
}

func TestSessionE2E(t *testing.T) {
	alice, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create Alice's session: %v", err)
	}

	bob, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create Bob's session: %v", err)
	}

	alicePubKey := alice.GetPublicKeyBase64()
	bobPubKey := bob.GetPublicKeyBase64()

	if err := alice.SetPeerPublicKey(bobPubKey); err != nil {
		t.Fatalf("Alice failed to import Bob's key: %v", err)
	}
	if err := bob.SetPeerPublicKey(alicePubKey); err != nil {
		t.Fatalf("Bob failed to import Alice's key: %v", err)
	}
	if alice.IsEstablished() || !alice.IsPending() {
		t.Fatal("Alice should be pending until Bob's handshake is imported")
	}
	if err := alice.SetPeerHandshake(bob.GetHandshakeBase64()); err != nil {
		t.Fatalf("Alice failed to import Bob's handshake: %v", err)
	}
	if err := bob.SetPeerHandshake(alice.GetHandshakeBase64()); err != nil {
		t.Fatalf("Bob failed to import Alice's handshake: %v", err)
	}

	if !alice.IsEstablished() {
		t.Error("Alice's session not established")
	}
	if !bob.IsEstablished() {
		t.Error("Bob's session not established")
	}

	message := "Hello Bob! This is a secret message."
	encrypted, err := alice.Encrypt(message)
	if err != nil {
		t.Fatalf("Alice failed to encrypt: %v", err)
	}

	// Encrypted format must be 3 space-separated parts
	parts := strings.Fields(encrypted)
	if len(parts) != 4 {
		t.Fatalf("Expected 4-part message format, got: %q", encrypted)
	}

	decrypted, err := bob.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Bob failed to decrypt: %v", err)
	}
	if decrypted != message {
		t.Errorf("Message mismatch: got %q, want %q", decrypted, message)
	}

	reply := "Hi Alice! Got your message."
	encryptedReply, err := bob.Encrypt(reply)
	if err != nil {
		t.Fatalf("Bob failed to encrypt reply: %v", err)
	}

	decryptedReply, err := alice.Decrypt(encryptedReply)
	if err != nil {
		t.Fatalf("Alice failed to decrypt reply: %v", err)
	}
	if decryptedReply != reply {
		t.Errorf("Reply mismatch: got %q, want %q", decryptedReply, reply)
	}
}

func TestSessionForwardSecrecy(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	message := "Same message"
	var ciphertexts []string

	for i := 0; i < 5; i++ {
		ct, err := alice.Encrypt(message)
		if err != nil {
			t.Fatalf("Encrypt %d failed: %v", i, err)
		}
		ciphertexts = append(ciphertexts, ct)
	}

	// All ciphertexts must differ (different keys per message)
	for i := 0; i < len(ciphertexts); i++ {
		for j := i + 1; j < len(ciphertexts); j++ {
			if ciphertexts[i] == ciphertexts[j] {
				t.Errorf("Ciphertexts %d and %d are same, forward secrecy violated", i, j)
			}
		}
	}

	for i, ct := range ciphertexts {
		pt, err := bob.Decrypt(ct)
		if err != nil {
			t.Fatalf("Decrypt %d failed: %v", i, err)
		}
		if pt != message {
			t.Errorf("Message %d mismatch", i)
		}
	}
}

func TestSessionDHRatchetRotation(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	// Alice sends, Bob receives (triggers Bob's needsDHStep)
	ct1, err := alice.Encrypt("msg 1")
	if err != nil {
		t.Fatalf("Alice Encrypt: %v", err)
	}
	if _, err := bob.Decrypt(ct1); err != nil {
		t.Fatalf("Bob Decrypt: %v", err)
	}

	// Bob replies (DH step fires: new ratchet key in Bob's message)
	ct2, err := bob.Encrypt("reply 1")
	if err != nil {
		t.Fatalf("Bob Encrypt: %v", err)
	}

	// Alice decrypts Bob's reply (DH step: Alice gets new recv chain)
	if _, err := alice.Decrypt(ct2); err != nil {
		t.Fatalf("Alice Decrypt reply: %v", err)
	}

	// Alice sends again (DH step: new send ratchet key)
	ct3, err := alice.Encrypt("msg 2")
	if err != nil {
		t.Fatalf("Alice Encrypt 2: %v", err)
	}

	// Extract ratchet pub key from first and third message — must differ after DH step
	parts1 := strings.Fields(ct1)
	parts3 := strings.Fields(ct3)
	if parts1[2] == parts3[2] {
		t.Error("Alice's ratchet key did not rotate after DH step")
	}

	// Bob must decrypt Alice's second-epoch message
	if _, err := bob.Decrypt(ct3); err != nil {
		t.Fatalf("Bob Decrypt epoch 2: %v", err)
	}
}

func TestSessionReplayRejected(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	ct, err := alice.Encrypt("secret")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// First decrypt succeeds
	if _, err := bob.Decrypt(ct); err != nil {
		t.Fatalf("First decrypt failed: %v", err)
	}

	// Replaying the same ciphertext must fail (message already consumed / too old)
	if _, err := bob.Decrypt(ct); err == nil {
		t.Error("Expected replay to be rejected, but decryption succeeded")
	}
}

func TestSessionAuthFailureDoesNotAdvanceRatchet(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	ct, err := alice.Encrypt("secret")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	parts := strings.Fields(ct)
	if len(parts) != 4 {
		t.Fatalf("Expected 4-part message format, got: %q", ct)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("Decode ciphertext: %v", err)
	}
	ciphertext[len(ciphertext)-1] ^= 0x01
	tampered := strings.Join([]string{parts[0], parts[1], parts[2], base64.StdEncoding.EncodeToString(ciphertext)}, " ")

	if _, err := bob.Decrypt(tampered); err == nil {
		t.Fatal("Expected tampered message to fail authentication")
	}

	pt, err := bob.Decrypt(ct)
	if err != nil {
		t.Fatalf("Valid message failed after auth failure rollback: %v", err)
	}
	if pt != "secret" {
		t.Fatalf("Decrypted text mismatch: got %q", pt)
	}
}

func TestSessionForgedHeaderDoesNotAdvanceRatchet(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	// Forge a message with a brand new ratchet pub key and a msgNum that
	// exceeds Ratchet.maxSkip (100). This causes GetRecvKey to perform a
	// full DH ratchet step successfully and then fail while skipping keys —
	// the error path that must also leave the ratchet unchanged.
	forgedKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	forgedPub := base64.StdEncoding.EncodeToString(forgedKey.PublicKey().Bytes())
	forgedCt := base64.StdEncoding.EncodeToString([]byte("not-a-real-ciphertext"))
	forged := "9999 0 " + forgedPub + " " + forgedCt

	if _, err := bob.Decrypt(forged); err == nil {
		t.Fatal("Expected forged out-of-range message to fail")
	}

	ct, err := alice.Encrypt("hello")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := bob.Decrypt(ct)
	if err != nil {
		t.Fatalf("Valid message failed after forged-header rollback: %v", err)
	}
	if pt != "hello" {
		t.Fatalf("Decrypted text mismatch: got %q", pt)
	}
}

func TestSessionRejectsRepeatedPeerKeyImport(t *testing.T) {
	alice, _ := session.NewSession()
	bob, _ := session.NewSession()

	if err := alice.SetPeerPublicKey(bob.GetPublicKeyBase64()); err != nil {
		t.Fatalf("First key import failed: %v", err)
	}
	if err := alice.SetPeerPublicKey(bob.GetPublicKeyBase64()); err == nil {
		t.Fatal("Expected repeated key import to fail")
	}
}

func TestSensitiveInputsAreNotAddedToHistory(t *testing.T) {
	sensitive := []string{
		"e secret message",
		"d 0 ratchet ciphertext",
		"key public-key",
		"0 ratchet ciphertext",
	}
	for _, input := range sensitive {
		if shouldAddHistory(input) {
			t.Fatalf("Expected %q to be excluded from history", input)
		}
	}

	if !shouldAddHistory("status") {
		t.Fatal("Expected status to be included in history")
	}
}

func TestSessionNotEstablished(t *testing.T) {
	sess, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	if _, err = sess.Encrypt("test"); err == nil {
		t.Error("Expected error when encrypting without established session")
	}
	if _, err = sess.Decrypt("0 dGVzdA== dGVzdA=="); err == nil {
		t.Error("Expected error when decrypting without established session")
	}
}

func TestInvalidPublicKey(t *testing.T) {
	sess, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create session: %v", err)
	}

	if err = sess.SetPeerPublicKey("invalid-base64!"); err == nil {
		t.Error("Expected error for invalid base64")
	}

	// Valid base64 but wrong length
	if err = sess.SetPeerPublicKey("dGVzdA=="); err == nil {
		t.Error("Expected error for wrong key length")
	}
}

func TestVerificationWords(t *testing.T) {
	alice, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create Alice's session: %v", err)
	}
	bob, err := session.NewSession()
	if err != nil {
		t.Fatalf("Failed to create Bob's session: %v", err)
	}

	if alice.GetVerificationWords() != nil {
		t.Error("Expected nil verification words before session established")
	}

	completeHandshake(t, alice, bob)

	aliceWords := alice.GetVerificationWords()
	bobWords := bob.GetVerificationWords()

	if aliceWords == nil || bobWords == nil {
		t.Fatal("Expected non-nil verification words after session established")
	}
	if len(aliceWords) != 5 || len(bobWords) != 5 {
		t.Errorf("Expected 5 words, got Alice: %d, Bob: %d", len(aliceWords), len(bobWords))
	}
	for i := 0; i < 5; i++ {
		if aliceWords[i] != bobWords[i] {
			t.Errorf("Word mismatch at index %d: Alice=%s, Bob=%s", i, aliceWords[i], bobWords[i])
		}
	}

	t.Logf("Verification words: %v", aliceWords)
}

func TestMLKEMRoundTrip(t *testing.T) {
	dk, err := crypto.GenerateKEMKeyPair()
	if err != nil {
		t.Fatalf("GenerateKEMKeyPair: %v", err)
	}
	ek, err := crypto.ParseKEMPublicKey(dk.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatalf("ParseKEMPublicKey: %v", err)
	}
	ss, ct := crypto.KEMEncapsulate(ek)
	if len(ct) != crypto.KEMCiphertextSize {
		t.Fatalf("ciphertext size %d, want %d", len(ct), crypto.KEMCiphertextSize)
	}
	ss2, err := crypto.KEMDecapsulate(dk, ct)
	if err != nil {
		t.Fatalf("KEMDecapsulate: %v", err)
	}
	if string(ss) != string(ss2) {
		t.Fatal("ML-KEM shared secrets do not match")
	}
}

func TestHybridSecretDependsOnEveryInput(t *testing.T) {
	ecdh := make([]byte, 32)
	ssI := make([]byte, 32)
	ssR := make([]byte, 32)
	transcript := crypto.HandshakeTranscript([]byte("a"), []byte("b"), []byte("c"), []byte("d"))

	base, err := crypto.DeriveHybridSecret(ecdh, ssI, ssR, transcript)
	if err != nil {
		t.Fatal(err)
	}

	mutate := func(b []byte) []byte { c := append([]byte(nil), b...); c[0] ^= 1; return c }
	variants := map[string][]byte{}
	variants["ecdh"], _ = crypto.DeriveHybridSecret(mutate(ecdh), ssI, ssR, transcript)
	variants["kemInit"], _ = crypto.DeriveHybridSecret(ecdh, mutate(ssI), ssR, transcript)
	variants["kemResp"], _ = crypto.DeriveHybridSecret(ecdh, ssI, mutate(ssR), transcript)
	variants["transcript"], _ = crypto.DeriveHybridSecret(ecdh, ssI, ssR, mutate(transcript))
	variants["swapped"], _ = crypto.DeriveHybridSecret(ecdh, ssR, mutate(ssI), transcript)

	for name, v := range variants {
		if string(v) == string(base) {
			t.Errorf("hybrid secret did not change when %s changed", name)
		}
	}

	if _, err := crypto.DeriveHybridSecret(ecdh, ssI[:16], ssR, transcript); err == nil {
		t.Error("expected error for short ML-KEM secret")
	}
}

func TestSessionRejectsLegacyV1Key(t *testing.T) {
	sess, _ := session.NewSession()
	legacy := base64.StdEncoding.EncodeToString(make([]byte, 130))
	err := sess.SetPeerPublicKey(legacy)
	if err == nil || !strings.Contains(err.Error(), "legacy") {
		t.Fatalf("expected legacy-key error, got %v", err)
	}
}

func TestSessionRejectsOwnKeyAndHandshake(t *testing.T) {
	alice, _ := session.NewSession()
	bob, _ := session.NewSession()

	if err := alice.ImportKey(alice.GetPublicKeyBase64()); err == nil {
		t.Fatal("expected importing own public key to fail")
	}
	if err := alice.ImportKey(bob.GetPublicKeyBase64()); err != nil {
		t.Fatalf("import peer key: %v", err)
	}
	if err := alice.ImportKey(alice.GetHandshakeBase64()); err == nil {
		t.Fatal("expected importing own handshake to fail")
	}
	if alice.IsEstablished() {
		t.Fatal("session must not be established from own handshake")
	}
}

func TestSessionHandshakeBeforePublicKeyRejected(t *testing.T) {
	alice, _ := session.NewSession()
	bob, _ := session.NewSession()
	if err := bob.ImportKey(alice.GetPublicKeyBase64()); err != nil {
		t.Fatal(err)
	}
	if err := alice.ImportKey(bob.GetHandshakeBase64()); err == nil {
		t.Fatal("expected handshake import before public key import to fail")
	}
	// Alice can still complete the exchange in the right order.
	if err := alice.ImportKey(bob.GetPublicKeyBase64()); err != nil {
		t.Fatal(err)
	}
	if err := alice.ImportKey(bob.GetHandshakeBase64()); err != nil {
		t.Fatal(err)
	}
	if err := bob.ImportKey(alice.GetHandshakeBase64()); err != nil {
		t.Fatal(err)
	}
	ct, _ := alice.Encrypt("hi")
	if pt, err := bob.Decrypt(ct); err != nil || pt != "hi" {
		t.Fatalf("decrypt after recovered ordering: %q %v", pt, err)
	}
}

func TestSessionRejectsImportAfterEstablished(t *testing.T) {
	alice, bob := newEstablishedPair(t)
	if err := alice.ImportKey(bob.GetPublicKeyBase64()); err == nil {
		t.Fatal("expected public key import after establishment to fail")
	}
	if err := alice.ImportKey(bob.GetHandshakeBase64()); err == nil {
		t.Fatal("expected handshake import after establishment to fail")
	}
}

// A tampered ML-KEM ciphertext is not rejected outright (FIPS 203 implicit
// rejection) but must yield different keys: verification words differ and
// messages fail to authenticate.
func TestSessionTamperedHandshakeDetected(t *testing.T) {
	alice, _ := session.NewSession()
	bob, _ := session.NewSession()
	if err := alice.ImportKey(bob.GetPublicKeyBase64()); err != nil {
		t.Fatal(err)
	}
	if err := bob.ImportKey(alice.GetPublicKeyBase64()); err != nil {
		t.Fatal(err)
	}

	raw, _ := base64.StdEncoding.DecodeString(bob.GetHandshakeBase64())
	raw[100] ^= 0x01
	if err := alice.ImportKey(base64.StdEncoding.EncodeToString(raw)); err != nil {
		t.Fatalf("tampered handshake import: %v", err)
	}
	if err := bob.ImportKey(alice.GetHandshakeBase64()); err != nil {
		t.Fatal(err)
	}

	if strings.Join(alice.GetVerificationWords(), " ") == strings.Join(bob.GetVerificationWords(), " ") {
		t.Fatal("verification words must differ after handshake tampering")
	}
	ct, _ := alice.Encrypt("secret")
	if _, err := bob.Decrypt(ct); err == nil {
		t.Fatal("expected decryption to fail after handshake tampering")
	}
}

// An attacker who substitutes only the ML-KEM key in Bob's bundle (e.g. a
// quantum adversary who can already break ECDH) must be detected.
func TestSessionKEMKeySubstitutionDetected(t *testing.T) {
	alice, _ := session.NewSession()
	bob, _ := session.NewSession()
	mallory, _ := session.NewSession()

	bobRaw, _ := base64.StdEncoding.DecodeString(bob.GetPublicKeyBase64())
	malRaw, _ := base64.StdEncoding.DecodeString(mallory.GetPublicKeyBase64())
	forged := append([]byte(nil), bobRaw...)
	copy(forged[1+130:], malRaw[1+130:]) // replace ML-KEM encapsulation key

	if err := alice.ImportKey(base64.StdEncoding.EncodeToString(forged)); err != nil {
		t.Fatal(err)
	}
	if err := bob.ImportKey(alice.GetPublicKeyBase64()); err != nil {
		t.Fatal(err)
	}
	if err := alice.ImportKey(bob.GetHandshakeBase64()); err != nil {
		t.Fatal(err)
	}
	if err := bob.ImportKey(alice.GetHandshakeBase64()); err != nil {
		t.Fatal(err)
	}

	if strings.Join(alice.GetVerificationWords(), " ") == strings.Join(bob.GetVerificationWords(), " ") {
		t.Fatal("verification words must differ when the ML-KEM key is substituted")
	}
}

func decryptOK(t *testing.T, s *session.Session, ct, want string) {
	t.Helper()
	pt, err := s.Decrypt(ct)
	if err != nil {
		t.Fatalf("decrypt %q: %v", want, err)
	}
	if pt != want {
		t.Fatalf("decrypt mismatch: got %q, want %q", pt, want)
	}
}

func encryptOK(t *testing.T, s *session.Session, m string) string {
	t.Helper()
	ct, err := s.Encrypt(m)
	if err != nil {
		t.Fatalf("encrypt %q: %v", m, err)
	}
	return ct
}

// Regression: both parties typing at once (crossing messages) used to fork the
// root chain permanently.
func TestSessionCrossingMessagesStaySynchronised(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	a0 := encryptOK(t, alice, "a0")
	decryptOK(t, bob, a0, "a0")
	b0 := encryptOK(t, bob, "b0")
	a1 := encryptOK(t, alice, "a1") // sent before Alice sees b0
	decryptOK(t, alice, b0, "b0")
	decryptOK(t, bob, a1, "a1")
	b1 := encryptOK(t, bob, "b1")
	a2 := encryptOK(t, alice, "a2")
	decryptOK(t, alice, b1, "b1")
	decryptOK(t, bob, a2, "a2")

	for i := 0; i < 10; i++ {
		decryptOK(t, bob, encryptOK(t, alice, "a"), "a")
		decryptOK(t, alice, encryptOK(t, bob, "b"), "b")
	}
}

// Regression: a late message from a previous epoch used to be lost.
func TestSessionLateMessageFromPreviousEpoch(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	decryptOK(t, bob, encryptOK(t, alice, "a0"), "a0")
	b0 := encryptOK(t, bob, "b0")
	b1 := encryptOK(t, bob, "b1") // delayed
	decryptOK(t, alice, b0, "b0")
	decryptOK(t, bob, encryptOK(t, alice, "a1"), "a1")
	b2 := encryptOK(t, bob, "b2") // new epoch

	decryptOK(t, alice, b2, "b2")
	decryptOK(t, alice, b1, "b1")
	if _, err := alice.Decrypt(b1); err == nil {
		t.Fatal("replay of late message must be rejected")
	}
	decryptOK(t, bob, encryptOK(t, alice, "a2"), "a2")
}

// Regression: a newer-epoch message arriving before an older one used to fail.
func TestSessionNewerEpochBeforeOlder(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	decryptOK(t, bob, encryptOK(t, alice, "x0"), "x0")
	y0 := encryptOK(t, bob, "y0")
	decryptOK(t, bob, encryptOK(t, alice, "x1"), "x1")
	y1 := encryptOK(t, bob, "y1")

	decryptOK(t, alice, y1, "y1")
	decryptOK(t, alice, y0, "y0")
}

// The responder (and the initiator) can each send several messages before
// hearing from the other side, and all of them decrypt in any order.
func TestSessionBothSendBeforeReceiving(t *testing.T) {
	alice, bob := newEstablishedPair(t)

	var fromA, fromB []string
	for i := 0; i < 3; i++ {
		fromA = append(fromA, encryptOK(t, alice, "a"+strconv.Itoa(i)))
		fromB = append(fromB, encryptOK(t, bob, "b"+strconv.Itoa(i)))
	}
	for _, i := range []int{2, 0, 1} {
		decryptOK(t, bob, fromA[i], "a"+strconv.Itoa(i))
		decryptOK(t, alice, fromB[i], "b"+strconv.Itoa(i))
	}
	decryptOK(t, bob, encryptOK(t, alice, "after"), "after")
	decryptOK(t, alice, encryptOK(t, bob, "after"), "after")
}

func TestSessionForgedPNDoesNotAdvanceRatchet(t *testing.T) {
	alice, bob := newEstablishedPair(t)
	decryptOK(t, bob, encryptOK(t, alice, "a0"), "a0")
	encryptOK(t, bob, "b0")

	forgedKey, _ := crypto.GenerateKeyPair()
	forged := "0 9999 " + base64.StdEncoding.EncodeToString(forgedKey.PublicKey().Bytes()) +
		" " + base64.StdEncoding.EncodeToString(make([]byte, 40))
	if _, err := alice.Decrypt(forged); err == nil {
		t.Fatal("expected forged huge PN to fail")
	}
	decryptOK(t, bob, encryptOK(t, alice, "a1"), "a1")
	decryptOK(t, alice, encryptOK(t, bob, "b1"), "b1")
}

// Randomised network simulation: both parties send at arbitrary times and
// messages are delivered in arbitrary order. Every message must decrypt.
func TestSessionRandomInterleavings(t *testing.T) {
	type msg struct{ ct, pt string }
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		alice, bob := newEstablishedPair(t)
		var toBob, toAlice []msg
		counter := 0

		deliver := func(queue *[]msg, to *session.Session) {
			i := rng.Intn(len(*queue))
			m := (*queue)[i]
			*queue = append((*queue)[:i], (*queue)[i+1:]...)
			pt, err := to.Decrypt(m.ct)
			if err != nil || pt != m.pt {
				t.Fatalf("seed %d: decrypt %q failed: %v (got %q)", seed, m.pt, err, pt)
			}
		}

		for step := 0; step < 300; step++ {
			counter++
			switch rng.Intn(4) {
			case 0:
				p := "a" + strconv.Itoa(counter)
				toBob = append(toBob, msg{encryptOK(t, alice, p), p})
			case 1:
				p := "b" + strconv.Itoa(counter)
				toAlice = append(toAlice, msg{encryptOK(t, bob, p), p})
			case 2:
				if len(toBob) > 0 {
					deliver(&toBob, bob)
				}
			case 3:
				if len(toAlice) > 0 {
					deliver(&toAlice, alice)
				}
			}
		}
		for len(toBob) > 0 {
			deliver(&toBob, bob)
		}
		for len(toAlice) > 0 {
			deliver(&toAlice, alice)
		}
	}
}
