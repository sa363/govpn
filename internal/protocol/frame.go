package protocol

import (
	"encoding/binary"
	"errors"
)

const (
	// FrameHeaderSize is the total size of the frame header in bytes.
	FrameHeaderSize = 8

	// MaxPayloadSize is the maximum payload size in bytes (wire limit: uint16).
	MaxPayloadSize = 65535

	// frameMagic is the magic number for frame validation: "VON" + null byte.
	frameMagic = 0x564F4E00
)

// Frame flags.
const (
	// FlagCompressed indicates the payload is LZ4 compressed.
	FlagCompressed = 0x01
	// FlagKeepAlive indicates this is a keep-alive frame.
	FlagKeepAlive = 0x04
	// FlagControl indicates an in-band control message (cert updates, etc).
	// Использует байт Reserved из заголовка — обратно совместимо: старые
	// узлы не выставляют флаг, а новые игнорируют кадры без него.
	FlagControl = 0x08
)

// Header represents the VPN frame header (8 bytes).
type Header struct {
	Magic    uint32 // 4 bytes: magic number
	Length   uint16 // 2 bytes: payload length
	Flags    uint8  // 1 byte: flags
	Reserved uint8  // 1 byte: reserved for future use
}

// Frame represents a VPN protocol frame.
type Frame struct {
	Header  Header
	Payload []byte
}

// NewFrame creates a new Frame with the given payload and flags.
// Возвращает ошибку, если payload превышает MaxPayloadSize: молчаливое
// усечение портило бы IP-пакет (битая контрольная сумма) без сигнала
// вызывающему (finding #6).
func NewFrame(payload []byte, flags uint8) (*Frame, error) {
	if len(payload) > MaxPayloadSize {
		return nil, errors.New("payload exceeds maximum size")
	}

	return &Frame{
		Header: Header{
			Magic:    frameMagic,
			Length:   uint16(len(payload)),
			Flags:    flags,
			Reserved: 0,
		},
		Payload: payload,
	}, nil
}

// Marshal serializes the frame to bytes.
// Format: [Magic(4)][Length(2)][Flags(1)][Reserved(1)][Payload(N)]
func (f *Frame) Marshal() ([]byte, error) {
	if !f.IsValid() {
		return nil, errors.New("invalid frame: magic number mismatch")
	}

	if len(f.Payload) > MaxPayloadSize {
		return nil, errors.New("payload exceeds maximum size")
	}

	totalSize := FrameHeaderSize + len(f.Payload)
	buf := make([]byte, totalSize)

	// Write header fields in big-endian order
	binary.BigEndian.PutUint32(buf[0:4], f.Header.Magic)
	binary.BigEndian.PutUint16(buf[4:6], f.Header.Length)
	buf[6] = f.Header.Flags
	buf[7] = f.Header.Reserved

	// Copy payload
	copy(buf[FrameHeaderSize:], f.Payload)

	return buf, nil
}

// UnmarshalFrame deserializes bytes into a Frame.
func UnmarshalFrame(data []byte) (*Frame, error) {
	if len(data) < FrameHeaderSize {
		return nil, errors.New("data too short for frame header")
	}

	frame := &Frame{}

	// Parse header fields in big-endian order
	frame.Header.Magic = binary.BigEndian.Uint32(data[0:4])
	frame.Header.Length = binary.BigEndian.Uint16(data[4:6])
	frame.Header.Flags = data[6]
	frame.Header.Reserved = data[7]

	// Validate magic number
	if frame.Header.Magic != frameMagic {
		return nil, errors.New("invalid magic number")
	}

	// Validate length
	payloadSize := int(frame.Header.Length)
	if payloadSize > MaxPayloadSize {
		return nil, errors.New("payload length exceeds maximum")
	}

	if len(data) < FrameHeaderSize+payloadSize {
		return nil, errors.New("data too short for declared payload length")
	}

	// Extract payload
	frame.Payload = make([]byte, payloadSize)
	copy(frame.Payload, data[FrameHeaderSize:FrameHeaderSize+payloadSize])

	return frame, nil
}

// IsValid checks if the frame has a valid magic number and length.
func (f *Frame) IsValid() bool {
	if f == nil {
		return false
	}

	if f.Header.Magic != frameMagic {
		return false
	}

	if int(f.Header.Length) > MaxPayloadSize {
		return false
	}

	if len(f.Payload) != int(f.Header.Length) {
		return false
	}

	return true
}

// IsCompressed returns true if the frame has the compressed flag set.
func (f *Frame) IsCompressed() bool {
	return f.Header.Flags&FlagCompressed != 0
}

// IsKeepAlive returns true if the frame has the keep-alive flag set.
func (f *Frame) IsKeepAlive() bool {
	return f.Header.Flags&FlagKeepAlive != 0
}

// IsControl returns true if the frame carries a control message.
func (f *Frame) IsControl() bool {
	return f.Header.Flags&FlagControl != 0
}
