package protocol

import (
	"errors"

	lz4 "github.com/pierrec/lz4/v4"
)

const (
	// CompressionThreshold is the minimum payload size to trigger compression.
	// Payloads smaller than this are not compressed to avoid overhead.
	CompressionThreshold = 64
)

// Compress compresses data using LZ4 if the data is larger than the threshold.
// Returns the compressed data or an error.
func Compress(data []byte) ([]byte, error) {
	return CompressInto(data, make([]byte, lz4.CompressBlockBound(len(data))))
}

// CompressInto сжимает data в переданный буфер dst (без аллокации на вызов).
// Буфер должен быть не меньше lz4.CompressBlockBound(len(data)).
// Возвращает под-срез dst с результатом, либо исходные data, если сжатие
// не уменьшило размер (n == 0).
func CompressInto(data, dst []byte) ([]byte, error) {
	if len(data) < CompressionThreshold {
		return data, nil
	}

	n, err := lz4.CompressBlock(data, dst, nil)
	if err != nil {
		return nil, err
	}

	if n == 0 {
		// Compression didn't reduce size, return original
		return data, nil
	}

	return dst[:n], nil
}

// Decompress decompresses LZ4 compressed data.
// Размер распакованных данных определяется самим потоком LZ4:
// буфер берётся максимально возможным (MaxPayloadSize), а результат
// обрезается до фактического числа распакованных байт.
func Decompress(data []byte) ([]byte, error) {
	return DecompressInto(data, make([]byte, MaxPayloadSize))
}

// DecompressInto распаковывает LZ4-данные в переданный буфер dst
// (без аллокации на вызов). Буфер должен быть не меньше MaxPayloadSize.
func DecompressInto(data, dst []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty compressed data")
	}

	n, err := lz4.UncompressBlock(data, dst)
	if err != nil {
		return nil, err
	}

	return dst[:n], nil
}

// ShouldCompress returns true if the data should be compressed based on the threshold.
func ShouldCompress(data []byte) bool {
	return len(data) >= CompressionThreshold
}
