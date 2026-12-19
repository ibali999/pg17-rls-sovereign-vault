package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	ErrInvalidKeyLength   = errors.New("vault: AES-256 key must be exactly 32 bytes")
	ErrInvalidTenantScope = errors.New("vault: tenantID and vaultScope must be non-empty")
	ErrTamperedOrCrossAAD = errors.New("vault: AEAD authentication failed (tampered ciphertext or cross-tenant AAD mismatch)")
)

// Envelope holds an AES-256-GCM sealed payload bound to a specific tenant AAD.
type Envelope struct {
	Nonce      []byte
	Ciphertext []byte
}

func buildAAD(tenantID, vaultScope string) []byte {
	return []byte("alsaeedi-vault:v1|tenant=" + tenantID + "|scope=" + vaultScope)
}

// SealTenantSecret encrypts plaintext with AES-256-GCM while binding tenantID and vaultScope into GCM AdditionalData (AAD).
// Even if an attacker copied a ciphertext row across tenants, decryption under another tenantID fails cryptographically.
func SealTenantSecret(key32 []byte, tenantID, vaultScope string, plaintext []byte) (Envelope, error) {
	if len(key32) != 32 {
		return Envelope{}, ErrInvalidKeyLength
	}
	if tenantID == "" || vaultScope == "" {
		return Envelope{}, ErrInvalidTenantScope
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Envelope{}, err
	}
	aad := buildAAD(tenantID, vaultScope)
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return Envelope{Nonce: nonce, Ciphertext: ct}, nil
}

// OpenTenantSecret verifies the GCM tag against (tenantID, vaultScope) AAD and decrypts the financial payload.
func OpenTenantSecret(key32 []byte, tenantID, vaultScope string, env Envelope) ([]byte, error) {
	if len(key32) != 32 {
		return nil, ErrInvalidKeyLength
	}
	if tenantID == "" || vaultScope == "" {
		return nil, ErrInvalidTenantScope
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(env.Nonce) != gcm.NonceSize() {
		return nil, ErrTamperedOrCrossAAD
	}
	pt, err := gcm.Open(nil, env.Nonce, env.Ciphertext, buildAAD(tenantID, vaultScope))
	if err != nil {
		return nil, ErrTamperedOrCrossAAD
	}
	return pt, nil
}

// GenerateTOTPCode implements RFC 6238 6-digit TOTP generation for 2FA vault unlock verification.
func GenerateTOTPCode(secret []byte, unixSeconds int64) string {
	step := uint64(unixSeconds / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], step)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (int(sum[offset])&0x7f)<<24 |
		(int(sum[offset+1])&0xff)<<16 |
		(int(sum[offset+2])&0xff)<<8 |
		(int(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binCode%1000000)
}
