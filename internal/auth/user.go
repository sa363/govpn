package auth

import (
	"crypto/x509"
	"math/big"
	"net"
	"time"
)

// User представляет аутентифицированного VPN-клиента.
type User struct {
	// ID это уникальный идентификатор клиента (CN сертификата).
	ID string
	// SerialNumber это серийный номер клиентского сертификата.
	SerialNumber *big.Int
	// IP это адрес, назначенный клиенту внутри VPN-подсети.
	IP net.IP
	// Subnet это VPN-подсеть, в которую входит клиент.
	Subnet *net.IPNet
	// ConnectedAt это время установления соединения.
	ConnectedAt time.Time
}

// Authenticator проверяет клиентские сертификаты и управляет их отзывом.
type Authenticator interface {
	// Authenticate проверяет сертификат клиента и возвращает пользователя
	// с назначенным IP-адресом. Возвращает ошибку, если сертификат
	// не подписан CA, истёк, отозван или в подсети нет свободных адресов.
	Authenticate(cert *x509.Certificate) (*User, error)
	// Revoke отзывает сертификат по серийному номеру.
	Revoke(certSerial []byte) error
}
