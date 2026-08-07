// Command genserver генерирует серверный сертификат, подписанный корневым CA.
//
// Пример:
//
//	go run ./scripts/genserver -host vpn.example.com
//	go run ./scripts/genserver -host vpn.example.com -cert certs/server.crt -key certs/server.key
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn/pkg/crypto"
	"vpn/scripts/internal/certutil"
)

func main() {
	host := flag.String("host", "localhost", "имя хоста (DNSName) серверного сертификата")
	caCertPath := flag.String("ca-cert", "certs/ca.crt", "сертификат корневого CA")
	caKeyPath := flag.String("ca-key", "certs/ca.key", "ключ корневого CA")
	certPath := flag.String("cert", "certs/server.crt", "путь для сохранения серверного сертификата")
	keyPath := flag.String("key", "certs/server.key", "путь для сохранения серверного ключа")
	flag.Parse()

	caCert, caKey, err := certutil.LoadCA(*caCertPath, *caKeyPath)
	if err != nil {
		fatal("load CA", err)
	}

	cert, err := crypto.GenerateServerCert(caCert, caKey, *host)
	if err != nil {
		fatal("generate server certificate", err)
	}

	if err := certutil.WriteCert(*certPath, cert.Certificate[0]); err != nil {
		fatal("write server certificate", err)
	}
	if err := certutil.WriteKey(*keyPath, cert.PrivateKey); err != nil {
		fatal("write server key", err)
	}

	fmt.Printf("generated %s, %s\n", *certPath, *keyPath)
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "genserver: %s: %v\n", msg, err)
	os.Exit(1)
}
