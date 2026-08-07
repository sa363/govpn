package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// Типы управляющих сообщений (первый байт полезной нагрузки кадра).
// Кадры помечаются флагом FlagControl и передаются по установленному
// соединению (уже внутри mTLS-туннеля), поэтому не требуют собственной
// аутентификации.
const (
	// MsgCertUpdate — сервер → клиент: новый комплект сертификатов.
	// Тело: JSON-сериализованный CertUpdateBody.
	MsgCertUpdate = 0x01
	// MsgCertAck — клиент → сервер: сертификаты получены и применены.
	MsgCertAck = 0x02
	// MsgReconnect — сервер → клиент: переподключиться, чтобы
	// установить соединение с новыми сертификатами.
	MsgReconnect = 0x03
	// MsgAssignIP — сервер → клиент: IP-адрес, назначенный клиенту
	// из пула подсети. Отправляется сразу после установления соединения,
	// до потока IP-пакетов. Клиент применяет его как фактический адрес
	// интерфейса: local_addr в конфиге — лишь «запрос», пул может выдать
	// другой адрес. Тело: JSON-сериализованный AssignIPBody.
	MsgAssignIP = 0x04
)

// AssignIPBody — полезная нагрузка MsgAssignIP.
type AssignIPBody struct {
	// IP — адрес, назначенный клиенту внутри VPN-подсети.
	IP string `json:"ip"`
	// Mask — длина префикса VPN-подсети (например 24 для 10.0.0.0/24).
	Mask int `json:"mask"`
}

// MarshalAssignIP сериализует тело назначенного адреса.
func MarshalAssignIP(b *AssignIPBody) ([]byte, error) {
	if b == nil {
		return nil, errors.New("protocol: nil AssignIPBody")
	}
	if net.ParseIP(b.IP) == nil {
		return nil, fmt.Errorf("protocol: invalid assigned IP %q", b.IP)
	}
	if b.Mask < 0 || b.Mask > 32 {
		return nil, fmt.Errorf("protocol: invalid mask %d (want 0-32)", b.Mask)
	}
	return json.Marshal(b)
}

// UnmarshalAssignIP десериализует тело назначенного адреса.
func UnmarshalAssignIP(data []byte) (*AssignIPBody, error) {
	var b AssignIPBody
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	if net.ParseIP(b.IP) == nil {
		return nil, fmt.Errorf("protocol: invalid assigned IP %q", b.IP)
	}
	if b.Mask < 0 || b.Mask > 32 {
		return nil, fmt.Errorf("protocol: invalid mask %d (want 0-32)", b.Mask)
	}
	return &b, nil
}

// CertUpdateBody — полезная нагрузка MsgCertUpdate.
type CertUpdateBody struct {
	// Iter — порядковый номер обновления. Защищает от применения
	// устаревшего (replayed) обновления после успешного применения.
	Iter uint64 `json:"iter"`
	// CA — PEM корневого CA. Передаётся всегда: при ротации CA
	// клиент должен начать доверять новому корню.
	CA []byte `json:"ca"`
	// Cert — PEM клиентского сертификата (может быть пустым, если
	// обновился только CA — тогда клиент продолжает использовать
	// текущий сертификат).
	Cert []byte `json:"cert,omitempty"`
	// Key — PEM закрытого ключа клиента (может быть пустым).
	Key []byte `json:"key,omitempty"`
}

// NewControlFrame создаёт управляющий кадр с заданным типом сообщения.
// Полезная нагрузка кадра: [msgType][body...].
// Возвращает ошибку при переполнении MaxPayloadSize (не должно происходить:
// тела управляющих сообщений — JSON обновлений сертификатов, много меньше лимита).
func NewControlFrame(msgType byte, body []byte) (*Frame, error) {
	payload := make([]byte, 1+len(body))
	payload[0] = msgType
	copy(payload[1:], body)
	return NewFrame(payload, FlagControl)
}

// ControlType извлекает тип управляющего сообщения и тело из кадра.
// Возвращает false, если кадр не является управляющим или пуст.
func ControlType(frame *Frame) (msgType byte, body []byte, ok bool) {
	if frame == nil || !frame.IsControl() || len(frame.Payload) == 0 {
		return 0, nil, false
	}
	return frame.Payload[0], frame.Payload[1:], true
}

// MarshalCertUpdate сериализует тело обновления сертификатов.
func MarshalCertUpdate(b *CertUpdateBody) ([]byte, error) {
	if b == nil {
		return nil, errors.New("protocol: nil CertUpdateBody")
	}
	if len(b.CA) == 0 {
		return nil, errors.New("protocol: CertUpdateBody.CA is required")
	}
	return json.Marshal(b)
}

// UnmarshalCertUpdate десериализует тело обновления сертификатов.
func UnmarshalCertUpdate(data []byte) (*CertUpdateBody, error) {
	var b CertUpdateBody
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	if len(b.CA) == 0 {
		return nil, errors.New("protocol: CertUpdateBody.CA is required")
	}
	return &b, nil
}
