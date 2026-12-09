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
	// IP это IPv4-адрес, назначенный клиенту внутри VPN-подсети.
	IP net.IP
	// Subnet это IPv4 VPN-подсеть, в которую входит клиент.
	Subnet *net.IPNet
	// IP6 это IPv6-адрес, назначенный клиенту внутри IPv6-подсети.
	// nil, если IPv6 в туннеле не используется.
	IP6 net.IP
	// Subnet6 это IPv6 VPN-подсеть клиента (nil, если IPv6 не настроен).
	Subnet6 *net.IPNet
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
