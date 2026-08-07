package protocol

import (
	"bytes"
	"net"
	"testing"

	lz4 "github.com/pierrec/lz4/v4"
)

// TestReadBufferReused проверяет контракт переиспользования буферов:
// Payload кадра указывает на внутренний буфер соединения и перезаписывается
// следующим чтением (аллокация make([]byte, length) на кадр отсутствует).
func TestReadBufferReused(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{})
	pcB := NewProtocolConn(b, ProtocolOptions{})
	defer pcA.Close()
	defer pcB.Close()

	p1 := bytes.Repeat([]byte{0x01}, 20)
	p2 := bytes.Repeat([]byte{0x02}, 40)

	// net.Pipe синхронный: читать нужно в отдельной горутине.
	gotCh := make(chan []byte, 2)
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			p, err := pcB.ReadIPPacket()
			if err != nil {
				errCh <- err
				return
			}
			gotCh <- p
		}
	}()

	if err := pcA.WriteIPPacket(p1); err != nil {
		t.Fatalf("write p1: %v", err)
	}
	got1 := <-gotCh
	if !bytes.Equal(got1, p1) {
		t.Fatal("first packet mismatch")
	}

	if err := pcA.WriteIPPacket(p2); err != nil {
		t.Fatalf("write p2: %v", err)
	}
	got2 := <-gotCh
	if !bytes.Equal(got2, p2) {
		t.Fatal("second packet mismatch")
	}
	select {
	case err := <-errCh:
		t.Fatalf("read: %v", err)
	default:
	}

	// Оба пакета должны указывать на один и тот же переиспользуемый буфер.
	if &got1[0] != &got2[0] {
		t.Fatal("payload buffers are not reused (allocation per frame)")
	}
}

// TestCompressIntoUsesProvidedBuffer проверяет, что CompressInto/DecompressInto
// пишут в переданный буфер (без аллокации) и результат корректен.
func TestCompressIntoUsesProvidedBuffer(t *testing.T) {
	data := bytes.Repeat([]byte("ab"), 1000)

	dst := make([]byte, lz4.CompressBlockBound(len(data)))
	comp, err := CompressInto(data, dst)
	if err != nil {
		t.Fatalf("CompressInto: %v", err)
	}
	if len(comp) >= len(data) {
		t.Fatalf("compressible data did not shrink: %d >= %d", len(comp), len(data))
	}
	if &comp[0] != &dst[0] {
		t.Fatal("CompressInto did not use the provided buffer")
	}

	restored, err := DecompressInto(comp, make([]byte, MaxPayloadSize))
	if err != nil {
		t.Fatalf("DecompressInto: %v", err)
	}
	if !bytes.Equal(restored, data) {
		t.Fatal("round-trip mismatch")
	}
}

// TestDecompressEmpty проверяет обработку пустых данных в DecompressInto.
func TestDecompressEmpty(t *testing.T) {
	if _, err := DecompressInto(nil, make([]byte, MaxPayloadSize)); err == nil {
		t.Fatal("DecompressInto(nil) expected error, got nil")
	}
}

// TestNewFrameRejectsOversizedPayload проверяет, что payload больше
// MaxPayloadSize отклоняется с ошибкой, а не молча обрезается (finding #6).
func TestNewFrameRejectsOversizedPayload(t *testing.T) {
	oversized := make([]byte, MaxPayloadSize+1)
	if _, err := NewFrame(oversized, 0); err == nil {
		t.Fatal("NewFrame(oversized) expected error, got nil")
	}

	// Граничное значение проходит.
	f, err := NewFrame(make([]byte, MaxPayloadSize), 0)
	if err != nil {
		t.Fatalf("NewFrame(MaxPayloadSize): %v", err)
	}
	if f.Header.Length != MaxPayloadSize {
		t.Fatalf("length = %d, want %d", f.Header.Length, MaxPayloadSize)
	}
}
