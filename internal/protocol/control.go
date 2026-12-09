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
	// IP — адрес, назначенный клиенту внутри VPN-подсети (IPv4).
	IP string `json:"ip"`
	// Mask — длина префикса IPv4-подсети (например 24 для 10.0.0.0/24).
	Mask int `json:"mask"`
	// IP6 — IPv6-адрес, назначенный клиенту. Пустое значение означает,
	// что IPv6 в туннеле не используется (сервер без network.subnet6):
	// старые клиенты такое поле просто игнорируют.
	IP6 string `json:"ip6,omitempty"`
	// Mask6 — длина префикса IPv6-подсети (например 64). Значима только
	// при непустом IP6.
	Mask6 int `json:"mask6,omitempty"`
}

// validateAssignIP проверяет корректность назначенных адресов.
// IPv4-часть обязательна (обратная совместимость), IPv6-часть — опциональна.
func validateAssignIP(b *AssignIPBody) error {
	if b == nil {
		return errors.New("protocol: nil AssignIPBody")
	}
	ip := net.ParseIP(b.IP)
	if ip == nil {
		return fmt.Errorf("protocol: invalid assigned IP %q", b.IP)
	}
	if ip.To4() == nil {
		return fmt.Errorf("protocol: assigned IP %q is not IPv4", b.IP)
	}
	if b.Mask < 0 || b.Mask > 32 {
		return fmt.Errorf("protocol: invalid mask %d (want 0-32)", b.Mask)
	}
	if b.IP6 == "" {
		return nil
	}
	ip6 := net.ParseIP(b.IP6)
	if ip6 == nil || ip6.To4() != nil {
		return fmt.Errorf("protocol: invalid assigned IPv6 %q", b.IP6)
	}
	if b.Mask6 < 1 || b.Mask6 > 128 {
		return fmt.Errorf("protocol: invalid IPv6 mask %d (want 1-128)", b.Mask6)
	}
	return nil
}

// MarshalAssignIP сериализует тело назначенного адреса.
func MarshalAssignIP(b *AssignIPBody) ([]byte, error) {
	if err := validateAssignIP(b); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}

// UnmarshalAssignIP десериализует тело назначенного адреса.
func UnmarshalAssignIP(data []byte) (*AssignIPBody, error) {
	var b AssignIPBody
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	if err := validateAssignIP(&b); err != nil {
		return nil, err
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
