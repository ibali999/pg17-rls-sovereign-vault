package vault

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestTenantAADBindingPreventsCrossTenantSubstitution(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	secret := []byte(`{"net_profit_iqd": 148500000, "currency": "IQD"}`)
	env, err := SealTenantSecret(key, "tenant-alpha", "financial-vault", secret)
	if err != nil {
		t.Fatal(err)
	}

	got, err := OpenTenantSecret(key, "tenant-alpha", "financial-vault", env)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("expected clean decrypt for matching tenant AAD, err=%v", err)
	}

	// Cross-tenant AAD substitution attack MUST fail even with identical master key
	if _, err := OpenTenantSecret(key, "tenant-beta", "financial-vault", env); err != ErrTamperedOrCrossAAD {
		t.Fatalf("expected ErrTamperedOrCrossAAD on cross-tenant replay, got %v", err)
	}
}

func TestRFC6238TOTPVector(t *testing.T) {
	// RFC 6238 test secret "12345678901234567890" at T=59 -> 287082
	secret := []byte("12345678901234567890")
	if code := GenerateTOTPCode(secret, 59); code != "287082" {
		t.Fatalf("expected RFC 6238 vector 287082, got %s", code)
	}
}

func BenchmarkSealOpenAES256GCM(b *testing.B) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	payload := []byte(`{"balance_iqd":92500000,"vault":"sovereign"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, _ := SealTenantSecret(key, "tenant-01", "ledger", payload)
		_, _ = OpenTenantSecret(key, "tenant-01", "ledger", env)
	}
}
