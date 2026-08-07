// Command genca генерирует корневой CA сертификат и ключ.
//
// Пример:
//
//	go run ./scripts/genca
//	go run ./scripts/genca -name "VPN Root CA" -cert certs/ca.crt -key certs/ca.key
//	go run ./scripts/genca -validity 8760h   # срок действия CA (по умолчанию 1 год)
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"vpn/pkg/crypto"
	"vpn/scripts/internal/certutil"
)

func main() {
	name := flag.String("name", "VPN Root CA", "Common Name (CN) корневого CA")
	certPath := flag.String("cert", "certs/ca.crt", "путь для сохранения сертификата CA")
	keyPath := flag.String("key", "certs/ca.key", "путь для сохранения ключа CA")
	validity := flag.Duration("validity", crypto.DefaultCAValidity, "срок действия CA (например, 8760h)")
	flag.Parse()

	cert, priv, err := crypto.GenerateCAValidity(*name, *validity)
	if err != nil {
		fatal("generate CA", err)
	}

	if err := certutil.WriteCert(*certPath, cert.Raw); err != nil {
		fatal("write CA certificate", err)
	}
	if err := certutil.WriteKey(*keyPath, priv); err != nil {
		fatal("write CA key", err)
	}

	fmt.Printf("generated %s, %s (valid until %s)\n", *certPath, *keyPath, cert.NotAfter.Format(time.RFC3339))
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "genca: %s: %v\n", msg, err)
	os.Exit(1)
}
