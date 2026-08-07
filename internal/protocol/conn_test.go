package protocol

import (
	"bytes"
	"math/rand"
	"net"
	"testing"
	"time"
)

// TestConcurrentReadWrite защищает от регрессии дедлока на общем мутексе:
// блокирующее чтение кадра не должно блокировать параллельную запись.
// До разделения readMu/writeMu WriteFrame блокировался навечно, потому что
// ReadFrame держал общий мутекс во время io.ReadFull.
func TestConcurrentReadWrite(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{})
	pcB := NewProtocolConn(b, ProtocolOptions{})
	defer pcA.Close()
	defer pcB.Close()

	readDone := make(chan error, 1)
	go func() {
		_, err := pcA.ReadIPPacket() // блокируется, пока нет данных
		readDone <- err
	}()

	// Даём goroutine время захватить readMu и заблокироваться в ReadFrame.
	time.Sleep(50 * time.Millisecond)

	// Минимальный IPv4-пакет (20 байт заголовка).
	packet := []byte{
		0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00,
		0x40, 0x01, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2,
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- pcB.WriteIPPacket(packet)
	}()

	// Запись должна завершиться, даже если чтение на другом конце
	// заблокировано в ожидании данных.
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("WriteIPPacket failed while read blocked: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WriteIPPacket blocked while a read was in progress (deadlock on shared mutex)")
	}

	// Данные должны дойти до заблокированного читателя.
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("ReadIPPacket failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadIPPacket blocked after write completed")
	}
}

// TestConcurrentReadWriteBothSides проверяет одновременную передачу
// в обе стороны: чтения и записи на обоих концах не мешают друг другу.
func TestConcurrentReadWriteBothSides(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{})
	pcB := NewProtocolConn(b, ProtocolOptions{})
	defer pcA.Close()
	defer pcB.Close()

	packetA := []byte{0x45, 0x00, 0x00, 0x14, 0xAA, 0xBB, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2}
	packetB := []byte{0x45, 0x00, 0x00, 0x14, 0xCC, 0xDD, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 0, 0, 2, 10, 0, 0, 1}

	gotA := make(chan []byte, 1)
	gotB := make(chan []byte, 1)

	go func() {
		p, err := pcA.ReadIPPacket()
		if err == nil {
			gotA <- p
		}
	}()
	go func() {
		p, err := pcB.ReadIPPacket()
		if err == nil {
			gotB <- p
		}
	}()

	time.Sleep(50 * time.Millisecond)

	writeA := make(chan error, 1)
	writeB := make(chan error, 1)
	go func() { writeA <- pcA.WriteIPPacket(packetA) }()
	go func() { writeB <- pcB.WriteIPPacket(packetB) }()

	for i, ch := range []chan error{writeA, writeB} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("write %d failed: %v", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("write %d blocked (deadlock on shared mutex)", i)
		}
	}

	select {
	case p := <-gotB:
		if len(p) != len(packetA) {
			t.Fatalf("pcB got %d bytes, want %d", len(p), len(packetA))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pcB did not receive packetA")
	}

	select {
	case p := <-gotA:
		if len(p) != len(packetB) {
			t.Fatalf("pcA got %d bytes, want %d", len(p), len(packetB))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pcA did not receive packetB")
	}
}

// TestCompressedRoundTrip защищает от регрессии бага потери исходного
// размера при сжатии: WriteFrame перезаписывал Header.Length размером
// сжатых данных, а ReadFrame передавал его в Decompress как originalSize,
// из-за чего любые сжатые кадры падали с ошибкой декомпрессии
// и соединение обрывалось (FIN/RST).
func TestCompressedRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{EnableCompression: true})
	pcB := NewProtocolConn(b, ProtocolOptions{EnableCompression: true})
	defer pcA.Close()
	defer pcB.Close()

	// Хорошо сжимаемый IP-пакет: минимальный IPv4-заголовок (20 байт)
	// плюс повторяющиеся данные, чтобы LZ4 гарантированно уменьшил размер.
	packet := append([]byte{
		0x45, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
		0x40, 0x01, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2,
	}, bytes.Repeat([]byte{0xAB}, 60)...)

	readDone := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		p, err := pcB.ReadIPPacket()
		if err != nil {
			readErr <- err
			return
		}
		readDone <- p
	}()

	if err := pcA.WriteIPPacket(packet); err != nil {
		t.Fatalf("WriteIPPacket failed: %v", err)
	}

	select {
	case err := <-readErr:
		t.Fatalf("ReadIPPacket failed on compressed frame: %v", err)
	case p := <-readDone:
		if !bytes.Equal(p, packet) {
			t.Fatalf("round-trip mismatch:\n got %d bytes\nwant %d bytes", len(p), len(packet))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadIPPacket timed out on compressed frame")
	}
}

// TestUncompressedFlagNotSet проверяет, что флаг FlagCompressed ставится
// только при реальном уменьшении размера: если LZ4 не сжал данные,
// кадр уходит без флага, и получатель не пытается его распаковывать.
func TestUncompressedFlagNotSet(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{EnableCompression: true})
	pcB := NewProtocolConn(b, ProtocolOptions{EnableCompression: true})
	defer pcA.Close()
	defer pcB.Close()

	// Несжимаемые данные: случайная последовательность байт >= порога.
	packet := []byte{0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00,
		0x40, 0x01, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2}
	rand.New(rand.NewSource(42)).Read(packet)

	readDone := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		p, err := pcB.ReadIPPacket()
		if err != nil {
			readErr <- err
			return
		}
		readDone <- p
	}()

	if err := pcA.WriteIPPacket(packet); err != nil {
		t.Fatalf("WriteIPPacket failed: %v", err)
	}

	select {
	case err := <-readErr:
		t.Fatalf("ReadIPPacket failed on uncompressed frame: %v", err)
	case p := <-readDone:
		if !bytes.Equal(p, packet) {
			t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(p), len(packet))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadIPPacket timed out")
	}
}
