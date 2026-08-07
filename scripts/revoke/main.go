// Command revoke отзывает сертификат по серийному номеру и сохраняет обновлённый CRL.
//
// CRL хранится в JSON-файле рядом с CA (по умолчанию certs/crl.json).
//
// Пример:
//
//	go run ./scripts/revoke 123456789
//	go run ./scripts/revoke -crl certs/crl.json 123456789
package main

import (
	"flag"
	"fmt"
	"math/big"
	"os"

	"vpn/internal/tls"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: revoke <serial-number> [flags]\n\nflags:\n")
		flag.PrintDefaults()
	}

	crlPath := flag.String("crl", "certs/crl.json", "путь к файлу CRL")
	flag.Parse()

	args := flag.Args()
	if len(args) != 1 {
		flag.Usage()
		os.Exit(2)
	}

	serial, ok := new(big.Int).SetString(args[0], 10)
	if !ok {
		fmt.Fprintf(os.Stderr, "revoke: invalid serial number %q\n", args[0])
		os.Exit(2)
	}

	crl, err := loadCRL(*crlPath)
	if err != nil {
		fatal("load CRL", err)
	}

	if tls.IsRevoked(crl, serial) {
		fmt.Printf("serial %s already revoked\n", serial)
		return
	}

	tls.Revoke(crl, serial)
	if err := tls.SaveCRL(crl, *crlPath); err != nil {
		fatal("save CRL", err)
	}

	fmt.Printf("revoked serial %s (total %d)\n", serial, len(crl.RevokedCertificates))
}

// loadCRL загружает существующий CRL или создаёт новый, если файла нет.
func loadCRL(path string) (*tls.CRL, error) {
	if _, err := os.Stat(path); err == nil {
		return tls.LoadCRL(path)
	}
	return tls.NewCRL(), nil
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "revoke: %s: %v\n", msg, err)
	os.Exit(1)
}
