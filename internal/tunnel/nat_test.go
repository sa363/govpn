//go:build linux
// +build linux

package tunnel

import (
	"reflect"
	"testing"
)

func TestParseSubnet(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "valid /24", in: "10.0.0.0/24", want: "10.0.0.0/24"},
		{name: "valid /8", in: "172.16.0.0/12", want: "172.16.0.0/12"},
		{name: "valid with host bits normalized", in: "10.0.0.5/24", want: "10.0.0.0/24"},
		{name: "missing prefix", in: "10.0.0.0", wantErr: true},
		{name: "invalid ip", in: "not-an-ip/24", wantErr: true},
		{name: "invalid prefix", in: "10.0.0.0/33", wantErr: true},
		{name: "empty", in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSubnet(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseSubnet(%q): expected error, got %q", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseSubnet(%q): unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("parseSubnet(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeCIDRs(t *testing.T) {
	tests := []struct {
		name    string
		in      []string
		want    []string
		wantErr bool
	}{
		{name: "empty", in: nil, want: []string{}},
		{name: "normalizes and dedups", in: []string{"10.0.0.5/24", "10.0.0.0/24", "192.168.1.1/16"}, want: []string{"10.0.0.0/24", "192.168.0.0/16"}},
		{name: "single", in: []string{"172.16.0.0/12"}, want: []string{"172.16.0.0/12"}},
		{name: "invalid", in: []string{"not-a-cidr"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeCIDRs(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizeCIDRs(%v): expected error, got %v", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeCIDRs(%v): unexpected error: %v", tt.in, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("NormalizeCIDRs(%v) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
