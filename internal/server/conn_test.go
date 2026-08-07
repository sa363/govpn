package server

import (
	"net"
	"testing"
)

// buildIPv4 собирает минимальный IPv4-пакет (20 байт заголовка)
// с заданными source и destination.
func buildIPv4(src, dst string) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, IHL=5
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	return pkt
}

// buildIPv6 собирает минимальный IPv6-пакет (40 байт заголовка)
// с заданными source и destination.
func buildIPv6(src, dst string) []byte {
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
			pkt:      buildIPv4("10.0.0.2", "10.0.0.1"),
			expected: "10.0.0.2",
			want:     true,
		},
		{
			name:     "ipv4 source differs",
			pkt:      buildIPv4("10.0.0.3", "10.0.0.1"),
			expected: "10.0.0.2",
			want:     false,
		},
		{
			name:     "ipv6 source matches",
			pkt:      buildIPv6("fd00::2", "fd00::1"),
			expected: "fd00::2",
			want:     true,
		},
		{
			name:     "ipv6 source differs",
			pkt:      buildIPv6("fd00::3", "fd00::1"),
			expected: "fd00::2",
			want:     false,
		},
		{
			name:     "truncated ipv4 header yields empty source",
			pkt:      []byte{0x45, 0x00, 0x00},
			expected: "10.0.0.2",
			want:     false,
		},
		{
			name:     "non-ip packet yields empty source",
			pkt:      []byte{0xff, 0xff, 0xff},
			expected: "10.0.0.2",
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
