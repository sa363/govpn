package client

import (
	"net"
	"testing"
)

// buildIPv4Packet собирает минимальный IPv4-пакет (20 байт заголовка)
// с заданными source и destination.
func buildIPv4Packet(src, dst string) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, IHL=5
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	return pkt
}

// buildIPv6Packet собирает минимальный IPv6-пакет (40 байт заголовка)
// с заданными source и destination.
func buildIPv6Packet(src, dst string) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x60 // IPv6
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	return pkt
}

func TestSrcMatches(t *testing.T) {
	tests := []struct {
		name     string
		pkt      []byte
		expected string
		want     bool
	}{
		{
			name:     "ipv4 source matches",
			pkt:      buildIPv4Packet("10.0.0.2", "10.0.0.1"),
			expected: "10.0.0.2",
			want:     true,
		},
		{
			name:     "ipv4 source differs",
			pkt:      buildIPv4Packet("10.0.0.3", "10.0.0.1"),
			expected: "10.0.0.2",
			want:     false,
		},
		{
			name:     "ipv6 source matches",
			pkt:      buildIPv6Packet("fd00::2", "fd00::1"),
			expected: "fd00::2",
			want:     true,
		},
		{
			name:     "ipv6 source differs",
			pkt:      buildIPv6Packet("fd00::3", "fd00::1"),
			expected: "fd00::2",
			want:     false,
		},
		{
			name:     "empty packet yields empty source",
			pkt:      nil,
			expected: "10.0.0.2",
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := srcMatches(tt.pkt, tt.expected); got != tt.want {
				t.Errorf("srcMatches(%v, %q) = %v, want %v", tt.pkt, tt.expected, got, tt.want)
			}
		})
	}
}

func TestLocalIP(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want string
	}{
		{"plain ipv4", "10.0.0.2", "10.0.0.2"},
		{"ipv4 with prefix", "10.0.0.2/24", "10.0.0.2"},
		{"plain ipv6", "fd00::2", "fd00::2"},
		{"ipv6 with prefix", "fd00::2/64", "fd00::2"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := localIP(tt.addr); got != tt.want {
				t.Errorf("localIP(%q) = %q, want %q", tt.addr, got, tt.want)
			}
		})
	}
}

func TestDstMatches(t *testing.T) {
	tests := []struct {
		name     string
		pkt      []byte
		expected string
		want     bool
	}{
		{
			name:     "ipv4 destination matches",
			pkt:      buildIPv4Packet("10.0.0.1", "10.0.0.2"),
			expected: "10.0.0.2",
			want:     true,
		},
		{
			name:     "ipv4 destination differs",
			pkt:      buildIPv4Packet("10.0.0.1", "10.0.0.3"),
			expected: "10.0.0.2",
			want:     false,
		},
		{
			name:     "ipv6 destination matches",
			pkt:      buildIPv6Packet("fd00::1", "fd00::2"),
			expected: "fd00::2",
			want:     true,
		},
		{
			name:     "ipv6 destination differs",
			pkt:      buildIPv6Packet("fd00::1", "fd00::3"),
			expected: "fd00::2",
			want:     false,
		},
		{
			name:     "truncated ipv4 header yields empty destination",
			pkt:      []byte{0x45, 0x00, 0x00},
			expected: "10.0.0.2",
			want:     false,
		},
		{
			name:     "non-ip packet yields empty destination",
			pkt:      []byte{0xff, 0xff},
			expected: "10.0.0.2",
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dstMatches(tt.pkt, tt.expected); got != tt.want {
				t.Errorf("dstMatches(%v, %q) = %v, want %v", tt.pkt, tt.expected, got, tt.want)
			}
		})
	}
}
