package tls

import (
	"crypto/ecdsa"
	"crypto/tls"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"vpn/pkg/crypto"
)

// serverKeyExchangeFixture создаёт CA и серверный сертификат; возвращает
// пути к сертификату сервера, его ключу и CA.
func serverKeyExchangeFixture(t *testing.T) (srvCert, srvKey, caFile string) {
	t.Helper()
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("Key Exchange Test CA")
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", ca.Raw)

	srv, err := crypto.GenerateServerCert(ca, caKey, "vpn.example.com")
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}
	srvCert = filepath.Join(dir, "server.crt")
	srvKey = filepath.Join(dir, "server.key")
	writePEM(t, srvCert, "CERTIFICATE", srv.Certificate[0])
	writeECKeyPEM(t, srvKey, srv.PrivateKey.(*ecdsa.PrivateKey))
	return srvCert, srvKey, caFile
}

// TestParseKeyExchange: пусто — hybrid; допустимые значения разбираются без
// учёта регистра; неизвестное значение и hybrid с max_version ниже TLS 1.3 —
// ошибки конфигурации.
func TestParseKeyExchange(t *testing.T) {
	tls12Only := VersionRange{Min: tls.VersionTLS12, Max: tls.VersionTLS12}
	tests := []struct {
		name    string
		in      string
		vr      VersionRange
		want    KeyExchange
		wantErr bool
	}{
		{"пусто — hybrid", "", VersionRange{}, KeyExchangeHybrid, false},
		{"hybrid", "hybrid", VersionRange{}, KeyExchangeHybrid, false},
		{"classical", "classical", VersionRange{}, KeyExchangeClassical, false},
		{"регистр и пробелы", " Classical ", VersionRange{}, KeyExchangeClassical, false},
		{"hybrid при max_version 1.2", "hybrid", tls12Only, "", true},
		{"classical при max_version 1.2", "classical", tls12Only, KeyExchangeClassical, false},
		{"неизвестное значение", "quantum", VersionRange{}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseKeyExchange(tt.in, tt.vr)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseKeyExchange(%q): expected error, got %q", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseKeyExchange(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("ParseKeyExchange(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// keyExchangeModes — ожидаемый набор групп по режимам обмена ключами.
var keyExchangeModes = []struct {
	name string
	kex  KeyExchange
	want []tls.CurveID
}{
	{"hybrid", KeyExchangeHybrid, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}},
	{"classical", KeyExchangeClassical, []tls.CurveID{tls.X25519, tls.CurveP256}},
}

// TestCurvePreferences: набор групп задаётся явно; пустой режим — hybrid.
func TestCurvePreferences(t *testing.T) {
	for _, tt := range keyExchangeModes {
		t.Run(tt.name, func(t *testing.T) {
			if got := curvePreferences(tt.kex); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("curvePreferences = %v, want %v", got, tt.want)
			}
		})
	}
	if got := curvePreferences(""); !reflect.DeepEqual(got, keyExchangeModes[0].want) {
		t.Fatalf("curvePreferences(\"\") = %v, want hybrid %v", got, keyExchangeModes[0].want)
	}
}

// TestServerConfigKeyExchange: набор групп задан и в базовом конфиге
// сервера, и в конфиге, пересобираемом на каждый handshake. mTLS при этом
// остаётся обязательным.
func TestServerConfigKeyExchange(t *testing.T) {
	srvCert, srvKey, caFile := serverKeyExchangeFixture(t)
	for _, tt := range keyExchangeModes {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _, err := NewServerConfigALPN(srvCert, srvKey, caFile, "", []string{"h2"}, tt.kex)
			if err != nil {
				t.Fatalf("NewServerConfigALPN: %v", err)
			}
			sub, err := cfg.GetConfigForClient(nil)
			if err != nil {
				t.Fatalf("GetConfigForClient: %v", err)
			}
			if !reflect.DeepEqual(cfg.CurvePreferences, tt.want) {
				t.Fatalf("CurvePreferences = %v, want %v", cfg.CurvePreferences, tt.want)
			}
			if !reflect.DeepEqual(sub.CurvePreferences, tt.want) {
				t.Fatalf("per-handshake CurvePreferences = %v, want %v", sub.CurvePreferences, tt.want)
			}
			if sub.ClientAuth != tls.RequireAndVerifyClientCert {
				t.Fatalf("ClientAuth = %v, want RequireAndVerifyClientCert", sub.ClientAuth)
			}
		})
	}
}

// TestClientConfigKeyExchange: режим из ClientVerifyOptions попадает в конфиг
// клиента; пустой и статический сборщик — hybrid.
func TestClientConfigKeyExchange(t *testing.T) {
	store, _ := hostnameFixture(t, "vpn.example.com")

	classical, err := ClientTLSConfigWithOptions(store, "vpn.example.com", nil,
		ClientVerifyOptions{KeyExchange: KeyExchangeClassical})
	if err != nil {
		t.Fatalf("classical: %v", err)
	}
	if !reflect.DeepEqual(classical.CurvePreferences, keyExchangeModes[1].want) {
		t.Fatalf("classical CurvePreferences = %v, want %v", classical.CurvePreferences, keyExchangeModes[1].want)
	}

	hybrid, err := ClientTLSConfigWithOptions(store, "vpn.example.com", nil, ClientVerifyOptions{})
	if err != nil {
		t.Fatalf("hybrid: %v", err)
	}
	if !reflect.DeepEqual(hybrid.CurvePreferences, keyExchangeModes[0].want) {
		t.Fatalf("hybrid CurvePreferences = %v, want %v", hybrid.CurvePreferences, keyExchangeModes[0].want)
	}

	legacy := ClientTLSConfigALPN(store, "vpn.example.com", nil)
	if !slices.Contains(legacy.CurvePreferences, tls.X25519MLKEM768) {
		t.Fatalf("ClientTLSConfigALPN CurvePreferences = %v, want hybrid", legacy.CurvePreferences)
	}
}
