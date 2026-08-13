package tls

import (
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestSaveCRLFileMode проверяет, что CRL пишется с правами 0600.
// (Unix-only: Windows не поддерживает chmod — всегда 0666.)
func TestSaveCRLFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode checks are Unix-only")
	}
	path := filepath.Join(t.TempDir(), "crl.json")
	if err := SaveCRL(NewCRL(), path); err != nil {
		t.Fatalf("SaveCRL: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("CRL file mode = %o, want 600", got)
	}
}

// TestLoadCRLValid проверяет загрузку корректного CRL.
func TestLoadCRLValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.json")
	crl := NewCRL()
	Revoke(crl, big.NewInt(12345))
	if err := SaveCRL(crl, path); err != nil {
		t.Fatalf("SaveCRL: %v", err)
	}

	loaded, err := LoadCRL(path)
	if err != nil {
		t.Fatalf("LoadCRL: %v", err)
	}
	if !IsRevoked(loaded, big.NewInt(12345)) {
		t.Error("expected serial 12345 to be revoked")
	}
	if IsRevoked(loaded, big.NewInt(999)) {
		t.Error("expected serial 999 to not be revoked")
	}
}

// TestLoadCRLRejectsMissingCreatedAt проверяет, что CRL без CreatedAt
// отклоняется (повреждённый файл — fail-closed, а не молчаливая загрузка).
func TestLoadCRLRejectsMissingCreatedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.json")
	if err := os.WriteFile(path, []byte(`{"revoked_certificates":[]}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := LoadCRL(path); err == nil {
		t.Fatal("LoadCRL: want error for missing CreatedAt, got nil")
	}
}

// TestLoadCRLRejectsNilSerial проверяет, что запись без серийного номера
// отклоняется: иначе IsRevoked упала бы с nil pointer (DoS через файл CRL).
func TestLoadCRLRejectsNilSerial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crl.json")
	data := `{"revoked_certificates":[{"serial_number":null,"revocation_time":"2026-01-01T00:00:00Z"}],"created_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := LoadCRL(path); err == nil {
		t.Fatal("LoadCRL: want error for nil serial, got nil")
	}
}

// TestIsRevokedNilSafe проверяет, что IsRevoked не паникует на nil.
func TestIsRevokedNilSafe(t *testing.T) {
	if IsRevoked(nil, big.NewInt(1)) {
		t.Error("IsRevoked(nil, serial) = true, want false")
	}
	if IsRevoked(NewCRL(), nil) {
		t.Error("IsRevoked(crl, nil) = true, want false")
	}
	// Запись с nil-серийником в памяти (обход валидации LoadCRL) — без паники.
	bad := &CRL{RevokedCertificates: []RevokedCertificate{{SerialNumber: nil}}}
	if IsRevoked(bad, big.NewInt(1)) {
		t.Error("IsRevoked with nil entry = true, want false")
	}
}

// TestIsRevokedIndexBuilt проверяет, что индекс строится при NewCRL/Revoke
// и после LoadCRL (O(1) поиск), и что вручную созданный CRL без индекса
// работает через линейный fallback.
func TestIsRevokedIndexBuilt(t *testing.T) {
	// NewCRL + Revoke — индекс должен быть построен.
	crl := NewCRL()
	Revoke(crl, big.NewInt(42))
	Revoke(crl, big.NewInt(43))
	Revoke(crl, big.NewInt(43)) // дубликат — без паники, idempotent
	if crl.revokedSet == nil {
		t.Fatal("NewCRL/Revoke did not build the index")
	}
	if !IsRevoked(crl, big.NewInt(42)) || !IsRevoked(crl, big.NewInt(43)) {
		t.Error("revoked serials not found via index")
	}
	if IsRevoked(crl, big.NewInt(44)) {
		t.Error("non-revoked serial found via index")
	}

	// LoadCRL — индекс перестраивается из файла.
	path := filepath.Join(t.TempDir(), "crl.json")
	if err := SaveCRL(crl, path); err != nil {
		t.Fatalf("SaveCRL: %v", err)
	}
	loaded, err := LoadCRL(path)
	if err != nil {
		t.Fatalf("LoadCRL: %v", err)
	}
	if loaded.revokedSet == nil {
		t.Fatal("LoadCRL did not build the index")
	}
	if !IsRevoked(loaded, big.NewInt(42)) || IsRevoked(loaded, big.NewInt(44)) {
		t.Error("index lookup after LoadCRL mismatch")
	}

	// Вручную созданный CRL без индекса — линейный fallback работает.
	manual := &CRL{
		RevokedCertificates: []RevokedCertificate{
			{SerialNumber: big.NewInt(7), RevocationTime: time.Now()},
		},
		CreatedAt: time.Now(),
	}
	if manual.revokedSet != nil {
		t.Fatal("expected nil index on manually built CRL")
	}
	if !IsRevoked(manual, big.NewInt(7)) || IsRevoked(manual, big.NewInt(8)) {
		t.Error("linear fallback lookup mismatch")
	}
}

// TestRevokeNilSafe проверяет, что Revoke с nil-аргументами не паникует.
func TestRevokeNilSafe(t *testing.T) {
	crl := NewCRL()
	Revoke(nil, big.NewInt(1))
	Revoke(crl, nil)
	if len(crl.RevokedCertificates) != 0 {
		t.Error("Revoke(crl, nil) appended an entry")
	}
}
