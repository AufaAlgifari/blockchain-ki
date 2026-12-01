package blockchain

import (
	"testing"
	"time"

	"sertichain/internal/crypto"
)

func setupTestChain(t *testing.T) (*Chain, string) {
	t.Helper()
	dir := t.TempDir()
	chain, err := NewChain(dir)
	if err != nil {
		t.Fatalf("NewChain failed: %v", err)
	}
	return chain, dir
}

func registerTestIssuer(t *testing.T, chain *Chain, issuerCode string) *cryptoKeyBundle {
	t.Helper()
	priv, err := crypto.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateECDSAKeyPair: %v", err)
	}
	pubHex, _ := crypto.EncodePublicKeyHex(&priv.PublicKey)

	tx := Transaction{
		Type:            TxRegisterIssuer,
		CertID:          issuerCode,
		IssuerID:        "SUPER_ADMIN",
		TargetPublicKey: pubHex,
		Timestamp:       time.Now().UTC(),
	}
	if err := tx.Sign(chain.AdminAuthority().PrivateKey); err != nil {
		t.Fatalf("sign register tx: %v", err)
	}
	if _, err := chain.SubmitTransactions([]Transaction{tx}); err != nil {
		t.Fatalf("submit register tx: %v", err)
	}
	return &cryptoKeyBundle{PrivHex: "", PubHex: pubHex, Priv: priv}
}

type cryptoKeyBundle struct {
	PrivHex string
	PubHex  string
	Priv    interface{}
}

func TestMerkleProofAndValidation(t *testing.T) {
	chain, _ := setupTestChain(t)
	priv, _ := crypto.GenerateECDSAKeyPair()
	pubHex, _ := crypto.EncodePublicKeyHex(&priv.PublicKey)

	regTx := Transaction{
		Type:            TxRegisterIssuer,
		CertID:          "ISS-TEST-01",
		IssuerID:        "SUPER_ADMIN",
		TargetPublicKey: pubHex,
		Timestamp:       time.Now().UTC(),
	}
	if err := regTx.Sign(chain.AdminAuthority().PrivateKey); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.SubmitTransactions([]Transaction{regTx}); err != nil {
		t.Fatal(err)
	}

	var txs []Transaction
	for i := 0; i < 3; i++ {
		tx := Transaction{
			Type:      TxIssue,
			CertID:    "CERT-TEST-" + string(rune('A'+i)),
			CertHash:  crypto.SHA256Hex([]byte("cert-" + string(rune('A'+i)))),
			IssuerID:  "ISS-TEST-01",
			HolderRef: "ref",
			Timestamp: time.Now().UTC(),
		}
		if err := tx.Sign(priv); err != nil {
			t.Fatal(err)
		}
		txs = append(txs, tx)
	}

	b, err := chain.SubmitTransactions(txs)
	if err != nil {
		t.Fatalf("SubmitTransactions: %v", err)
	}

	for _, tx := range txs {
		idx, root, proof, ok := chain.GetMerkleProof(tx.ID)
		if !ok {
			t.Fatalf("expected merkle proof for %s", tx.ID)
		}
		if idx != b.Index || root != b.MerkleRoot {
			t.Fatalf("unexpected block index or root")
		}
		if !VerifyMerkleProof(tx.ID, root, proof) {
			t.Fatalf("merkle proof verification failed for %s", tx.ID)
		}
	}

	if rep := chain.Validate(); !rep.Valid {
		t.Fatalf("expected valid chain, got: %s", rep.ErrorMessage)
	}
}

// ST-04, ST-05, ST-10
func TestSecurityRejections(t *testing.T) {
	chain, _ := setupTestChain(t)

	// ST-05: Unregistered issuer rejected
	unregPriv, _ := crypto.GenerateECDSAKeyPair()
	txUnreg := Transaction{
		Type:      TxIssue,
		CertID:    "CERT-UNREG-1",
		CertHash:  crypto.SHA256Hex([]byte("x")),
		IssuerID:  "ISS-ROGUE",
		Timestamp: time.Now().UTC(),
	}
	_ = txUnreg.Sign(unregPriv)
	if _, err := chain.SubmitTransactions([]Transaction{txUnreg}); err == nil {
		t.Fatal("ST-05 failed: expected unregistered issuer to be rejected")
	}

	// Register valid issuer
	pubHex, _ := crypto.EncodePublicKeyHex(&unregPriv.PublicKey)
	regTx := Transaction{
		Type:            TxRegisterIssuer,
		CertID:          "ISS-VALID-01",
		IssuerID:        "SUPER_ADMIN",
		TargetPublicKey: pubHex,
		Timestamp:       time.Now().UTC(),
	}
	_ = regTx.Sign(chain.AdminAuthority().PrivateKey)
	if _, err := chain.SubmitTransactions([]Transaction{regTx}); err != nil {
		t.Fatal(err)
	}

	// ST-04: Forged signature rejected
	txForged := Transaction{
		Type:      TxIssue,
		CertID:    "CERT-FORGE-1",
		CertHash:  crypto.SHA256Hex([]byte("y")),
		IssuerID:  "ISS-VALID-01",
		Timestamp: time.Now().UTC(),
	}
	_ = txForged.Sign(unregPriv)
	txForged.Signature = "3045022100deadbeef" // corrupt signature
	if _, err := chain.SubmitTransactions([]Transaction{txForged}); err == nil {
		t.Fatal("ST-04 failed: expected forged signature to be rejected")
	}

	// ST-10: Replay transaction rejected
	txValid := Transaction{
		Type:      TxIssue,
		CertID:    "CERT-REPLAY-1",
		CertHash:  crypto.SHA256Hex([]byte("z")),
		IssuerID:  "ISS-VALID-01",
		Timestamp: time.Now().UTC(),
	}
	_ = txValid.Sign(unregPriv)
	if _, err := chain.SubmitTransactions([]Transaction{txValid}); err != nil {
		t.Fatalf("first submit failed: %v", err)
	}
	if _, err := chain.SubmitTransactions([]Transaction{txValid}); err == nil {
		t.Fatal("ST-10 failed: expected replay transaction to be rejected")
	}
}

// ST-02 & ST-03: Block tampering & block deletion detection
func TestBlockTamperingAndDeletionDetection(t *testing.T) {
	chain, _ := setupTestChain(t)
	priv, _ := crypto.GenerateECDSAKeyPair()
	pubHex, _ := crypto.EncodePublicKeyHex(&priv.PublicKey)

	regTx := Transaction{
		Type:            TxRegisterIssuer,
		CertID:          "ISS-TAMPER-01",
		IssuerID:        "SUPER_ADMIN",
		TargetPublicKey: pubHex,
		Timestamp:       time.Now().UTC(),
	}
	_ = regTx.Sign(chain.AdminAuthority().PrivateKey)
	b1, err := chain.SubmitTransactions([]Transaction{regTx})
	if err != nil {
		t.Fatal(err)
	}

	tx2 := Transaction{
		Type:      TxIssue,
		CertID:    "CERT-TAMPER-2",
		CertHash:  crypto.SHA256Hex([]byte("data2")),
		IssuerID:  "ISS-TAMPER-01",
		Timestamp: time.Now().UTC(),
	}
	_ = tx2.Sign(priv)
	_, err = chain.SubmitTransactions([]Transaction{tx2})
	if err != nil {
		t.Fatal(err)
	}

	// ST-02: Tamper transaction inside block 1
	if err := chain.TamperBlockForDemo(b1.Index, "tamperedhash"); err != nil {
		t.Fatal(err)
	}
	rep := chain.Validate()
	if rep.Valid || rep.FailedBlock == nil || *rep.FailedBlock != int(b1.Index) {
		t.Fatalf("ST-02 failed: expected block %d to fail validation, got %+v", b1.Index, rep)
	}

	// ST-03: Delete block 1 and reload
	chain.Blocks = append(chain.Blocks[:1], chain.Blocks[2:]...)
	repDel := chain.Validate()
	if repDel.Valid {
		t.Fatal("ST-03 failed: expected chain validation to fail after block deletion")
	}
}
