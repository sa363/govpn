// Package certutil содержит общие утилиты для скриптов генерации сертификатов.
package certutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// WriteCert сохраняет DER-сертификат в PEM-файл (режим 0644).
func WriteCert(path string, der []byte) error {
	return writePEM(path, "CERTIFICATE", der, 0o644)
}

// WriteKey сохраняет закрытый ключ в PEM-файл (режим 0600).
func WriteKey(path string, key crypto.PrivateKey) error {
	var blockType string
	var der []byte
	var err error

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		der, err = x509.MarshalECPrivateKey(k)
		blockType = "EC PRIVATE KEY"
	default:
		der, err = x509.MarshalPKCS8PrivateKey(key)
		blockType = "PRIVATE KEY"
	}
	if err != nil {
		return err
	}

	return writePEM(path, blockType, der, 0o600)
}

// LoadCA загружает корневой CA (сертификат и ключ) из PEM-файлов.
func LoadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cert, err := readCert(certPath)
	if err != nil {
		return nil, nil, err
	}

	key, err := readPrivateKey(keyPath)
	if err != nil {
		return nil, nil, err
	}

	return cert, key, nil
}

// readCert читает первый сертификат из PEM-файла.
func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}

	return x509.ParseCertificate(block.Bytes)
}

// readPrivateKey читает закрытый ключ из PEM-файла (EC или PKCS#8).
func readPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}

	var key crypto.Signer
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed crypto.PrivateKey
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err == nil {
			key, _ = parsed.(crypto.Signer)
		}
	default:
		return nil, fmt.Errorf("unsupported key type %q in %s", block.Type, path)
	}
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errors.New("no usable private key found")
	}

	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("CA key must be ECDSA")
	}

	return ecKey, nil
}

// writePEM кодирует DER-данные в PEM и сохраняет в файл с заданным режимом.
func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	return os.WriteFile(path, data, mode)
}
