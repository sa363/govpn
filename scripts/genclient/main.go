// Command genclient генерирует клиентский сертификат, подписанный корневым CA.
//
// Пример:
//
//	go run ./scripts/genclient alice
//	go run ./scripts/genclient alice -cert certs/alice.crt -key certs/alice.key
//	go run ./scripts/genclient alice -validity 720h   # срок действия (по умолчанию 30 дней)
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"vpn/pkg/crypto"
	"vpn/scripts/internal/certutil"
)

// validClientID проверяет, что clientID безопасен для использования
// в именах файлов: только буквы, цифры, подчёркивание, дефис и точка;
// без разделителей путей, пробелов и спецсимволов. Запрещает ".."
// (обход каталога через путь вывода).
func validClientID(id string) bool {
	if id == "" || strings.Contains(id, "..") {
		return false
	}
	for _, r := range id {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.'
		if !valid {
			return false
		}
	}
	return true
}

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: genclient <client-id> [flags]\n\nflags:\n")
		flag.PrintDefaults()
	}

	caCertPath := flag.String("ca-cert", "certs/ca.crt", "сертификат корневого CA")
	caKeyPath := flag.String("ca-key", "certs/ca.key", "ключ корневого CA")
	certPath := flag.String("cert", "", "путь для сохранения клиентского сертификата (по умолчанию certs/<id>.crt)")
	keyPath := flag.String("key", "", "путь для сохранения клиентского ключа (по умолчанию certs/<id>.key)")
	validity := flag.Duration("validity", crypto.DefaultClientLeafValidity, "срок действия клиентского сертификата (например, 720h)")
	flag.Parse()

	args := flag.Args()
	if len(args) != 1 {
		flag.Usage()
		os.Exit(2)
	}
	clientID := args[0]

	if !validClientID(clientID) {
		fatal("invalid client id",
			fmt.Errorf("%q — допустимы только буквы, цифры, '_', '-' и '.' (без '/' и '..')", clientID))
	}

	if *certPath == "" {
		*certPath = fmt.Sprintf("certs/%s.crt", clientID)
	}
	if *keyPath == "" {
		*keyPath = fmt.Sprintf("certs/%s.key", clientID)
	}

	caCert, caKey, err := certutil.LoadCA(*caCertPath, *caKeyPath)
	if err != nil {
		fatal("load CA", err)
	}

	cert, err := crypto.GenerateClientCertValidity(caCert, caKey, clientID, *validity)
	if err != nil {
		fatal("generate client certificate", err)
	}

	if err := certutil.WriteCert(*certPath, cert.Certificate[0]); err != nil {
		fatal("write client certificate", err)
	}
	if err := certutil.WriteKey(*keyPath, cert.PrivateKey); err != nil {
		fatal("write client key", err)
	}

	fmt.Printf("generated %s, %s (CN=%s)\n", *certPath, *keyPath, clientID)
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "genclient: %s: %v\n", msg, err)
	os.Exit(1)
}
