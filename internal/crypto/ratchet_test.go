package crypto

import "testing"

func newPair(t *testing.T) (alice, bob *Ratchet) {
	t.Helper()
	a, _ := GenerateKeyPair()
	b, _ := GenerateKeyPair()
	dh, err := a.ECDH(b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	alice, err = NewRatchet(secret, dh, a, b.PublicKey().Bytes(), true)
	if err != nil {
		t.Fatal(err)
	}
	bob, err = NewRatchet(secret, dh, b, a.PublicKey().Bytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

// The skipped-key cache must stay bounded even when many epochs each leave
// skipped keys behind, and late keys must still work until evicted.
func TestSkippedKeyCacheIsBounded(t *testing.T) {
	alice, bob := newPair(t)

	for epoch := 0; epoch < 15; epoch++ {
		var last Header
		for i := 0; i < 100; i++ {
			_, h, err := alice.NextSendKey()
			if err != nil {
				t.Fatal(err)
			}
			last = h
		}
		// Bob receives only the last message of each epoch: 99 keys skipped.
		if _, err := bob.GetRecvKey(last); err != nil {
			t.Fatalf("epoch %d: %v", epoch, err)
		}
		_, h, _ := bob.NextSendKey()
		if _, err := alice.GetRecvKey(h); err != nil {
			t.Fatalf("epoch %d reply: %v", epoch, err)
		}
		if len(bob.skippedKeys) > maxSkippedKeys || len(bob.skippedKeys) != len(bob.skippedOrder) {
			t.Fatalf("epoch %d: cache size %d, order %d", epoch, len(bob.skippedKeys), len(bob.skippedOrder))
		}
	}
	if len(bob.skippedKeys) != maxSkippedKeys {
		t.Fatalf("expected cache to be full at %d, got %d", maxSkippedKeys, len(bob.skippedKeys))
	}
}

func TestGetRecvKeyIsAtomicOnError(t *testing.T) {
	alice, bob := newPair(t)
	_, h, _ := alice.NextSendKey()

	forged, _ := GenerateKeyPair()
	before := bob.Snapshot()
	if _, err := bob.GetRecvKey(Header{RatchetPub: forged.PublicKey().Bytes(), N: 5000}); err == nil {
		t.Fatal("expected error")
	}
	if string(bob.rootKey) != string(before.rootKey) || bob.sendRatchetPriv != before.sendRatchetPriv ||
		bob.recvRatchetPub != nil || len(bob.skippedKeys) != 0 {
		t.Fatal("state changed after failed GetRecvKey")
	}
	if _, err := bob.GetRecvKey(h); err != nil {
		t.Fatalf("valid message after failed one: %v", err)
	}
}
