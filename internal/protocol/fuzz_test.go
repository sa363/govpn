package protocol

import (
	"bytes"
	"testing"
)

// FuzzDecompress проверяет, что Decompress никогда не паникует на произвольных
// входных данных (включая мусор после повреждения кадра) и возвращает либо
// корректные данные, либо ошибку.
func FuzzDecompress(f *testing.F) {
	// Seeds: валидные сжатые данные, пустые и мусорные.
	seed, err := Compress(bytes.Repeat([]byte("hello vpn"), 32))
	if err != nil {
		f.Fatalf("seed compress: %v", err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte("not lz4 at all"))
	f.Add([]byte{0x04, 0x22, 0x4d, 0x18, 0xff, 0xff, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := Decompress(data)
		if err != nil {
			return // невалидные данные — допустимо
		}
		// Корректные данные не должны приводить к выходу за границы буфера.
		if out == nil {
			t.Fatal("Decompress returned nil output without error")
		}
	})
}

// FuzzCompressRoundTrip проверяет свойство round-trip: если Compress реально
// уменьшил данные (len(compressed) < len(data) — аналог флага FlagCompressed
// на уровне кадра), то Decompress должен восстановить исходные байты без ошибок.
// Если данные не сжались (no-op: меньше порога или несжимаемые), Decompress
// на «сырых» данных не вызывается — это соответствует контракту кадра.
func FuzzCompressRoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("short"))
	f.Add(bytes.Repeat([]byte("x"), 65))
	f.Add(bytes.Repeat([]byte("compressible data "), 100))

	f.Fuzz(func(t *testing.T, data []byte) {
		compressed, err := Compress(data)
		if err != nil {
			t.Fatalf("Compress: %v", err)
		}
		if len(compressed) >= len(data) {
			return // no-op: сжатие не применялось
		}
		restored, err := Decompress(compressed)
		if err != nil {
			t.Fatalf("Decompress(Compress(%d bytes)): %v", len(data), err)
		}
		if !bytes.Equal(restored, data) {
			t.Fatalf("round-trip mismatch: got %d bytes, want %d", len(restored), len(data))
		}
	})
}
