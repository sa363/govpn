package tunnel

import (
	"errors"
	"fmt"
)

// ErrTUNClosed is returned when an operation is attempted on a closed TUN device.
var ErrTUNClosed = errors.New("tun: device is closed")

// ErrTUNInvalidName is returned when the provided TUN device name is invalid.
var ErrTUNInvalidName = errors.New("tun: invalid device name")

// ErrTUNCreateFailed is returned when the TUN device cannot be created.
type ErrTUNCreateFailed struct {
	Name string
	Err  error
}

func (e *ErrTUNCreateFailed) Error() string {
	return fmt.Sprintf("tun: failed to create device %q: %v", e.Name, e.Err)
}

func (e *ErrTUNCreateFailed) Unwrap() error {
	return e.Err
}

// ErrTUNReadFailed is returned when reading from the TUN device fails.
type ErrTUNReadFailed struct {
	Err error
}

func (e *ErrTUNReadFailed) Error() string {
	return fmt.Sprintf("tun: read failed: %v", e.Err)
}

func (e *ErrTUNReadFailed) Unwrap() error {
	return e.Err
}

// ErrTUNWriteFailed is returned when writing to the TUN device fails.
type ErrTUNWriteFailed struct {
	Err error
}

func (e *ErrTUNWriteFailed) Error() string {
	return fmt.Sprintf("tun: write failed: %v", e.Err)
}

func (e *ErrTUNWriteFailed) Unwrap() error {
	return e.Err
}

// ErrTUNCloseFailed is returned when closing the TUN device fails.
type ErrTUNCloseFailed struct {
	Err error
}

func (e *ErrTUNCloseFailed) Error() string {
	return fmt.Sprintf("tun: close failed: %v", e.Err)
}

func (e *ErrTUNCloseFailed) Unwrap() error {
	return e.Err
}

// ErrTUNConfigureFailed is returned when configuring the TUN interface fails.
type ErrTUNConfigureFailed struct {
	Name string
	Err  error
}

func (e *ErrTUNConfigureFailed) Error() string {
	return fmt.Sprintf("tun: failed to configure interface %q: %v", e.Name, e.Err)
}

func (e *ErrTUNConfigureFailed) Unwrap() error {
	return e.Err
}

// ErrTUNInvalidMTU is returned when an invalid MTU value is provided.
var ErrTUNInvalidMTU = errors.New("tun: invalid MTU, must be between 576 and 65535")

// ErrTUNNoSuchDevice is returned when the requested TUN device does not exist.
var ErrTUNNoSuchDevice = errors.New("tun: no such device")
