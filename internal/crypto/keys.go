package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
)

// GenerateECDSAKeyPair generates a new ECDSA P-256 key pair.
func GenerateECDSAKeyPair() (*ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ecdsa key: %w", err)
	}
	return priv, nil
}

// EncodePublicKeyHex encodes an ECDSA public key to PKIX DER hex string.
func EncodePublicKeyHex(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	return hex.EncodeToString(der), nil
}

// DecodePublicKeyHex decodes a PKIX DER hex string into an ECDSA public key.
func DecodePublicKeyHex(pubHex string) (*ecdsa.PublicKey, error) {
	der, err := hex.DecodeString(pubHex)
	if err != nil {
		return nil, fmt.Errorf("decode public key hex: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not ECDSA public key")
	}
	return pub, nil
}

// EncodePrivateKeyHex encodes an ECDSA private key to PKCS#8 DER hex string.
func EncodePrivateKeyHex(priv *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal private key: %w", err)
	}
	return hex.EncodeToString(der), nil
}

// DecodePrivateKeyHex decodes a PKCS#8 DER hex string into an ECDSA private key.
func DecodePrivateKeyHex(privHex string) (*ecdsa.PrivateKey, error) {
	der, err := hex.DecodeString(privHex)
	if err != nil {
		return nil, fmt.Errorf("decode private key hex: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not ECDSA private key")
	}
	return priv, nil
}

// SignASN1Hex signs the SHA-256 digest of msg using ECDSA P-256 and returns the hex-encoded ASN.1 signature.
func SignASN1Hex(priv *ecdsa.PrivateKey, msg []byte) (string, error) {
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign asn1: %w", err)
	}
	return hex.EncodeToString(sig), nil
}

// VerifyASN1Hex verifies a hex-encoded ASN.1 ECDSA signature against the SHA-256 digest of msg.
func VerifyASN1Hex(pub *ecdsa.PublicKey, msg []byte, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}
