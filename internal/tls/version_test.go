package tls

import (
	"crypto/tls"
	"testing"
)

func TestParseTLSVersion(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want uint16
		err  bool
	}{
		{"пустая строка — не задано", "", 0, false},
		{"1.0", "1.0", tls.VersionTLS10, false},
		{"1.1", "1.1", tls.VersionTLS11, false},
		{"1.2", "1.2", tls.VersionTLS12, false},
		{"1.3", "1.3", tls.VersionTLS13, false},
		{"TLS1.3 (приставка)", "TLS1.3", tls.VersionTLS13, false},
		{"TLS1.2 (приставка)", "TLS1.2", tls.VersionTLS12, false},
		{"несуществующая 1.4", "1.4", 0, true},
		{"SSL 3.0", "SSL3.0", 0, true},
		{"мусор", "banana", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTLSVersion(tt.in)
			if tt.err {
				if err == nil {
					t.Fatalf("ParseTLSVersion(%q): want error, got %v", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTLSVersion(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParseTLSVersion(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseVersionRange(t *testing.T) {
	tests := []struct {
		name string
		min  string
		max  string
		want VersionRange
		err  bool
	}{
		{"не задано — дефолт", "", "", VersionRange{}, false},
		{"полный диапазон", "1.2", "1.3", VersionRange{Min: tls.VersionTLS12, Max: tls.VersionTLS13}, false},
		{"одинаковые границы", "1.3", "1.3", VersionRange{Min: tls.VersionTLS13, Max: tls.VersionTLS13}, false},
		{"только min (max — дефолт 1.3)", "1.2", "", VersionRange{Min: tls.VersionTLS12}, false},
		{"только max ниже дефолта — пустой диапазон", "", "1.2", VersionRange{}, true},
		{"min > max", "1.3", "1.2", VersionRange{}, true},
		{"невалидный min", "1.4", "1.3", VersionRange{}, true},
		{"невалидный max", "1.2", "banana", VersionRange{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseVersionRange(tt.min, tt.max)
			if tt.err {
				if err == nil {
					t.Fatalf("ParseVersionRange(%q,%q): want error, got %+v", tt.min, tt.max, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseVersionRange(%q,%q): %v", tt.min, tt.max, err)
			}
			if got != tt.want {
				t.Errorf("ParseVersionRange(%q,%q) = %+v, want %+v", tt.min, tt.max, got, tt.want)
			}
		})
	}
}

func TestBaseConfigVersionRange(t *testing.T) {
	tests := []struct {
		name    string
		vr      VersionRange
		wantMin uint16
		wantMax uint16
	}{
		{"дефолт — строго TLS 1.3", VersionRange{}, tls.VersionTLS13, tls.VersionTLS13},
		{"диапазон 1.2–1.3", VersionRange{Min: tls.VersionTLS12, Max: tls.VersionTLS13}, tls.VersionTLS12, tls.VersionTLS13},
		{"только min — max по умолчанию", VersionRange{Min: tls.VersionTLS12}, tls.VersionTLS12, tls.VersionTLS13},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseConfig(tt.vr, nil, KeyExchangeHybrid)
			if cfg.MinVersion != tt.wantMin {
				t.Errorf("MinVersion = %d, want %d", cfg.MinVersion, tt.wantMin)
			}
			if cfg.MaxVersion != tt.wantMax {
				t.Errorf("MaxVersion = %d, want %d", cfg.MaxVersion, tt.wantMax)
			}
		})
	}
}
