package tls

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// CRL represents a certificate revocation list.
type CRL struct {
	RevokedCertificates []RevokedCertificate
	CreatedAt           time.Time

	// revokedSet — индекс «серийный номер → отозван» для O(1) поиска.
	// Не сериализуется (unexported); перестраивается при LoadCRL/NewCRL и
	// пополняется в Revoke. nil означает «индекс не построен» — тогда
	// IsRevoked выполняет линейный скан (защита для вручную созданных CRL).
	revokedSet map[string]struct{}
}

// RevokedCertificate represents a revoked certificate entry.
type RevokedCertificate struct {
	SerialNumber   *big.Int
	RevocationTime time.Time
}

// NewCRL creates an empty certificate revocation list.
func NewCRL() *CRL {
	return &CRL{
		RevokedCertificates: []RevokedCertificate{},
		CreatedAt:           time.Now(),
		revokedSet:          make(map[string]struct{}),
	}
}

// Revoke adds a certificate to the CRL by its serial number.
func Revoke(crl *CRL, serial *big.Int) {
	if crl == nil || serial == nil {
		return
	}
	crl.RevokedCertificates = append(crl.RevokedCertificates, RevokedCertificate{
		SerialNumber:   serial,
		RevocationTime: time.Now(),
	})
	if crl.revokedSet != nil {
		crl.revokedSet[serial.String()] = struct{}{}
	}
}

// IsRevoked checks if a certificate with the given serial number is in the CRL.
// Nil-аргументы обрабатываются без паники (возвращается false) — повреждённые
// данные не должны ронять сервер. При построенном индексе — O(1).
func IsRevoked(crl *CRL, serial *big.Int) bool {
	if crl == nil || serial == nil {
		return false
	}
	if crl.revokedSet != nil {
		_, ok := crl.revokedSet[serial.String()]
		return ok
	}
	// Индекс не построен (CRL создан вручную) — линейный скан.
	for _, cert := range crl.RevokedCertificates {
		if cert.SerialNumber != nil && cert.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// rebuildIndex строит индекс отозванных серийников из списка записей.
// Записи с nil-серийником пропускаются (не добавляются в индекс).
func (c *CRL) rebuildIndex() {
	c.revokedSet = make(map[string]struct{}, len(c.RevokedCertificates))
	for _, rc := range c.RevokedCertificates {
		if rc.SerialNumber == nil {
			continue
		}
		c.revokedSet[rc.SerialNumber.String()] = struct{}{}
	}
}

// SaveCRL saves the CRL to a file in JSON format.
// Права файла — 0600: CRL раскрывает, какие клиенты отозваны, и доступ
// на запись к нему позволял бы снимать отзывы (подробности — finding #8).
func SaveCRL(crl *CRL, path string) error {
	data, err := json.Marshal(crl)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// LoadCRL loads a CRL from a file and validates its integrity:
//   - CreatedAt обязано быть задано (ненулевое);
//   - каждый отозванный серийный номер не nil (иначе IsRevoked упал бы
//     с nil pointer при Cmp — повреждённый файл не должен ронять сервер).
func LoadCRL(path string) (*CRL, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var crl CRL
	if err := json.Unmarshal(data, &crl); err != nil {
		return nil, err
	}

	if crl.CreatedAt.IsZero() {
		return nil, errors.New("invalid CRL: missing CreatedAt")
	}
	for i, rc := range crl.RevokedCertificates {
		if rc.SerialNumber == nil {
			return nil, fmt.Errorf("invalid CRL: entry %d has no serial number", i)
		}
	}
	crl.rebuildIndex()

	return &crl, nil
}

// ToX509RevocationList converts the CRL to an x509.RevocationList.
func (c *CRL) ToX509RevocationList() *x509.RevocationList {
	revokedCerts := make([]pkix.RevokedCertificate, len(c.RevokedCertificates))
	for i, rc := range c.RevokedCertificates {
		revokedCerts[i] = pkix.RevokedCertificate{
			SerialNumber:   rc.SerialNumber,
			RevocationTime: rc.RevocationTime,
		}
	}

	return &x509.RevocationList{
		RevokedCertificates: revokedCerts,
	}
}

// FromX509RevocationList creates a CRL from an x509.RevocationList.
func FromX509RevocationList(x509CRL *x509.RevocationList) *CRL {
	revokedCerts := make([]RevokedCertificate, len(x509CRL.RevokedCertificates))
	for i, rc := range x509CRL.RevokedCertificates {
		revokedCerts[i] = RevokedCertificate{
			SerialNumber:   rc.SerialNumber,
			RevocationTime: rc.RevocationTime,
		}
	}

	result := &CRL{
		RevokedCertificates: revokedCerts,
		CreatedAt:           time.Now(),
	}
	result.rebuildIndex()
	return result
}
