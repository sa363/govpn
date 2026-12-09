package protocol

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewControlFrameAndControlType(t *testing.T) {
	body := []byte("hello")
	frame, err := NewControlFrame(MsgCertUpdate, body)
	if err != nil {
		t.Fatalf("NewControlFrame: %v", err)
	}

	if !frame.IsControl() {
		t.Fatal("expected control flag to be set")
	}

	msgType, gotBody, ok := ControlType(frame)
	if !ok {
		t.Fatal("expected ControlType to succeed")
	}
	if msgType != MsgCertUpdate {
		t.Fatalf("msgType = %d, want %d", msgType, MsgCertUpdate)
	}
	if string(gotBody) != string(body) {
		t.Fatalf("body = %q, want %q", gotBody, body)
	}

	// Обратная совместимость: обычный IP-кадр не управляющий.
	ipFrame, err := NewFrame([]byte{0x45, 0x00}, 0)
	if err != nil {
		t.Fatalf("NewFrame: %v", err)
	}
	if ipFrame.IsControl() {
		t.Fatal("IP frame must not be marked as control")
	}
	if _, _, ok := ControlType(ipFrame); ok {
		t.Fatal("ControlType must fail for non-control frame")
	}
}

func TestCertUpdateRoundTrip(t *testing.T) {
	b := &CertUpdateBody{
		Iter: 7,
		CA:   []byte("-----BEGIN CERTIFICATE-----\nCA\n"),
		Cert: []byte("-----BEGIN CERTIFICATE-----\nLEAF\n"),
		Key:  []byte("-----BEGIN EC PRIVATE KEY-----\nKEY\n"),
	}

	data, err := MarshalCertUpdate(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	got, err := UnmarshalCertUpdate(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Iter != 7 {
		t.Fatalf("iter = %d, want 7", got.Iter)
	}
	if string(got.CA) != string(b.CA) {
		t.Fatalf("CA mismatch")
	}
	if string(got.Cert) != string(b.Cert) {
		t.Fatalf("Cert mismatch")
	}
	if string(got.Key) != string(b.Key) {
		t.Fatalf("Key mismatch")
	}

	// CA обязателен.
	if _, err := MarshalCertUpdate(&CertUpdateBody{Cert: []byte("x")}); err == nil {
		t.Fatal("expected error for empty CA")
	}
	if _, err := UnmarshalCertUpdate([]byte(`{"iter":1}`)); err == nil {
		t.Fatal("expected error for missing CA")
	}
}

func TestAssignIPRoundTrip(t *testing.T) {
	b := &AssignIPBody{IP: "10.0.0.2", Mask: 24}

	data, err := MarshalAssignIP(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Полный путь: сериализация → control-кадр → извлечение → десериализация.
	frame, err := NewControlFrame(MsgAssignIP, data)
	if err != nil {
		t.Fatalf("NewControlFrame: %v", err)
	}
	if !frame.IsControl() {
		t.Fatal("expected control flag to be set")
	}
	msgType, body, ok := ControlType(frame)
	if !ok {
		t.Fatal("expected ControlType to succeed")
	}
	if msgType != MsgAssignIP {
		t.Fatalf("msgType = %d, want %d", msgType, MsgAssignIP)
	}

	got, err := UnmarshalAssignIP(body)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.IP != "10.0.0.2" {
		t.Fatalf("ip = %q, want 10.0.0.2", got.IP)
	}
	if got.Mask != 24 {
		t.Fatalf("mask = %d, want 24", got.Mask)
	}

	// Невалидные значения отклоняются.
	if _, err := MarshalAssignIP(&AssignIPBody{IP: "not-an-ip", Mask: 24}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := MarshalAssignIP(&AssignIPBody{IP: "10.0.0.2", Mask: 33}); err == nil {
		t.Fatal("expected error for mask > 32")
	}
	if _, err := UnmarshalAssignIP([]byte(`{"ip":"10.0.0.2","mask":24}`)); err != nil {
		t.Fatalf("unexpected error for valid JSON: %v", err)
	}
	if _, err := UnmarshalAssignIP([]byte(`{"ip":"bad","mask":24}`)); err == nil {
		t.Fatal("expected error for invalid IP in JSON")
	}
}

// pipeConn — пара соединений in-memory с потоковой семантикой
// (Read буферизует избыток, как настоящий net.Conn).
type pipeConn struct {
	peer *pipeConn
	ch   chan []byte
	mu   sync.Mutex
	buf  []byte
}

func newPipePair() (*pipeConn, *pipeConn) {
	a := &pipeConn{ch: make(chan []byte, 16)}
	b := &pipeConn{ch: make(chan []byte, 16)}
	a.peer = b
	b.peer = a
	return a, b
}

func (p *pipeConn) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for len(p.buf) == 0 {
		data, ok := <-p.ch
		if !ok {
			return 0, io.EOF
		}
		p.buf = data
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (p *pipeConn) Write(b []byte) (int, error) {
	p.peer.ch <- append([]byte(nil), b...)
	return len(b), nil
}

func (p *pipeConn) Close() error                     { return nil }
func (p *pipeConn) LocalAddr() net.Addr              { return nil }
func (p *pipeConn) RemoteAddr() net.Addr             { return nil }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

// TestReadIPPacketDispatchesControl проверяет, что управляющие кадры
// уходят в OnControl, а IP-кадры возвращаются как пакеты.
func TestReadIPPacketDispatchesControl(t *testing.T) {
	a, b := newPipePair()

	var gotType atomic.Int32
	var gotBody atomic.Value
	var calls atomic.Int32
	client := NewProtocolConn(a, ProtocolOptions{
		OnControl: func(msgType byte, body []byte) error {
			gotType.Store(int32(msgType))
			gotBody.Store(append([]byte(nil), body...))
			calls.Add(1)
			return nil
		},
	})

	// Пишущая сторона: управляющий кадр + IP-пакет.
	server := NewProtocolConn(b, ProtocolOptions{})

	// Control: cert update.
	body, _ := MarshalCertUpdate(&CertUpdateBody{Iter: 3, CA: []byte("ca")})
	cf, err := NewControlFrame(MsgCertUpdate, body)
	if err != nil {
		t.Fatalf("NewControlFrame: %v", err)
	}
	if err := server.WriteFrame(cf); err != nil {
		t.Fatalf("write control: %v", err)
	}
	// IP-пакет.
	if err := server.WriteIPPacket([]byte{0x45, 0x01, 0x02}); err != nil {
		t.Fatalf("write ip: %v", err)
	}

	pkt, err := client.ReadIPPacket()
	if err != nil {
		t.Fatalf("read ip: %v", err)
	}
	if len(pkt) != 3 || pkt[0] != 0x45 {
		t.Fatalf("unexpected packet: %v", pkt)
	}
	if calls.Load() != 1 {
		t.Fatalf("OnControl calls = %d, want 1", calls.Load())
	}
	if gotType.Load() != int32(MsgCertUpdate) {
		t.Fatalf("control type = %d, want %d", gotType.Load(), MsgCertUpdate)
	}
	bv := gotBody.Load().([]byte)
	unmarshaled, err := UnmarshalCertUpdate(bv)
	if err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if unmarshaled.Iter != 3 {
		t.Fatalf("iter = %d, want 3", unmarshaled.Iter)
	}
}

// TestReadIPPacketNoControlHandler проверяет, что без OnControl
// управляющие кадры пропускаются.
func TestReadIPPacketNoControlHandler(t *testing.T) {
	a, b := newPipePair()
	client := NewProtocolConn(a, ProtocolOptions{})
	server := NewProtocolConn(b, ProtocolOptions{})

	cf, err := NewControlFrame(MsgReconnect, nil)
	if err != nil {
		t.Fatalf("NewControlFrame: %v", err)
	}
	if err := server.WriteFrame(cf); err != nil {
		t.Fatalf("write control: %v", err)
	}
	if err := server.WriteIPPacket([]byte{0x45}); err != nil {
		t.Fatalf("write ip: %v", err)
	}

	pkt, err := client.ReadIPPacket()
	if err != nil {
		t.Fatalf("read ip: %v", err)
	}
	if len(pkt) != 1 || pkt[0] != 0x45 {
		t.Fatalf("unexpected packet: %v", pkt)
	}
}

// TestAssignIPv6RoundTrip проверяет передачу IPv6-адреса вместе с IPv4
// и валидацию IPv6-части (семейство, длина префикса).
func TestAssignIPv6RoundTrip(t *testing.T) {
	b := &AssignIPBody{IP: "10.0.0.2", Mask: 24, IP6: "fd00:88::2", Mask6: 64}

	data, err := MarshalAssignIP(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := UnmarshalAssignIP(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.IP6 != "fd00:88::2" || got.Mask6 != 64 {
		t.Fatalf("ipv6 = %q/%d, want fd00:88::2/64", got.IP6, got.Mask6)
	}

	// Без IPv6-части поле отсутствует в JSON (обратная совместимость).
	data, err = MarshalAssignIP(&AssignIPBody{IP: "10.0.0.2", Mask: 24})
	if err != nil {
		t.Fatalf("marshal v4-only: %v", err)
	}
	if string(data) != `{"ip":"10.0.0.2","mask":24}` {
		t.Fatalf("json = %s, want ipv6 fields omitted", data)
	}

	cases := []struct {
		name string
		body AssignIPBody
	}{
		{"ipv4 as v6", AssignIPBody{IP: "10.0.0.2", Mask: 24, IP6: "10.0.0.3", Mask6: 64}},
		{"bad v6", AssignIPBody{IP: "10.0.0.2", Mask: 24, IP6: "not-an-ip", Mask6: 64}},
		{"zero prefix", AssignIPBody{IP: "10.0.0.2", Mask: 24, IP6: "fd00:88::2", Mask6: 0}},
		{"prefix > 128", AssignIPBody{IP: "10.0.0.2", Mask: 24, IP6: "fd00:88::2", Mask6: 129}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := MarshalAssignIP(&tc.body); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}

	// Старый формат JSON (без ip6) читается.
	if _, err := UnmarshalAssignIP([]byte(`{"ip":"10.0.0.2","mask":24}`)); err != nil {
		t.Fatalf("unexpected error for legacy JSON: %v", err)
	}
}