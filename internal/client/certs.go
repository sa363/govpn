package client

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"vpn/internal/protocol"
	"vpn/pkg/crypto"
)

// onControl обрабатывает управляющие сообщения сервера:
//   - MsgCertUpdate — валидирует и применяет новый комплект сертификатов,
//     подтверждает получение (CertAck);
//   - MsgReconnect — закрывает текущее соединение: Run() увидит ошибку
//     и переподключится уже с новыми сертификатами.
//
// Вызывается из receiveLoop (поток чтения кадров).
func (c *Client) onControl(msgType byte, body []byte) error {
	switch msgType {
	case protocol.MsgCertUpdate:
		update, err := protocol.UnmarshalCertUpdate(body)
		if err != nil {
			return fmt.Errorf("client: bad cert update: %w", err)
		}

		// Игнорируем устаревшие/повторные обновления.
		if update.Iter <= c.certIter.Load() {
			c.log.Warn("ignoring stale cert update", "iter", update.Iter)
			return nil
		}

		if err := c.applyCertUpdate(update); err != nil {
			return err
		}
		c.certIter.Store(update.Iter)
		c.log.Info("certificates updated", "iter", update.Iter)

		// Подтверждаем применение.
		if err := c.sendCertAck(); err != nil {
			c.log.Warn("send cert ack failed", "error", err)
		}
		return nil

	case protocol.MsgReconnect:
		c.log.Info("server requested reconnect")
		c.mu.Lock()
		if c.conn != nil {
			_ = c.conn.Close() // Run() переподключится с новыми сертификатами
		}
		c.mu.Unlock()
		return nil

	case protocol.MsgAssignIP:
		assign, err := protocol.UnmarshalAssignIP(body)
		if err != nil {
			return fmt.Errorf("client: bad assigned IP: %w", err)
		}
		return c.applyAssignedIP(assign.IP, assign.Mask, assign.IP6, assign.Mask6)

	default:
		c.log.Warn("unknown control message", "type", msgType)
		return nil
	}
}

// applyAssignedIP применяет адреса, назначенные сервером (MsgAssignIP):
// сохраняет их как эффективные адреса клиента и, если они отличаются от
// текущих адресов TUN-интерфейса, переустанавливает адреса интерфейса
// и восстанавливает его маршруты (на Windows смена адреса через netsh
// сносит статические маршруты интерфейса, включая default через туннель).
// При совпадении (выдан адрес, совпадающий с конфиг-адресом) интерфейс
// не трогается — обычный случай без побочных сетевых операций.
//
// ip6 пуст, если IPv6 в туннеле не используется (сервер без network.subnet6):
// тогда IPv6-адрес интерфейсу не назначается.
func (c *Client) applyAssignedIP(ip string, mask int, ip6 string, mask6 int) error {
	addr := fmt.Sprintf("%s/%d", ip, mask)
	var addr6 string
	if ip6 != "" {
		if mask6 <= 0 {
			return fmt.Errorf("client: assigned IPv6 %s without prefix length", ip6)
		}
		addr6 = fmt.Sprintf("%s/%d", ip6, mask6)
	}

	c.mu.Lock()
	c.assignedIP = ip
	c.assignedIP6 = ip6
	unchanged4 := c.ifaceAddr == addr
	changed6 := addr6 != "" && c.ifaceAddr6 != addr6
	c.mu.Unlock()

	if unchanged4 && !changed6 {
		c.log.Info("server assigned IP (matches interface)", "ip", ip, "mask", mask, "ip6", ip6)
		return nil
	}

	if c.tunnel == nil {
		return errors.New("client: tunnel not initialized")
	}

	if !unchanged4 {
		if err := c.setIfaceAddr(c.tunnel.Name(), addr); err != nil {
			return fmt.Errorf("client: set assigned address %s: %w", addr, err)
		}
	}
	if changed6 {
		if err := c.setIfaceAddr6(c.tunnel.Name(), addr6); err != nil {
			return fmt.Errorf("client: set assigned IPv6 address %s: %w", addr6, err)
		}
	}

	// Восстанавливаем маршруты интерфейса: netsh set address source=static
	// пересоздаёт конфигурацию IPv4 и сносит статические маршруты (включая
	// default через туннель). Linux — no-op (netlink маршруты не трогает).
	// ifaceAddr фиксируем только после успеха: при ошибке соединение
	// оборвётся (ошибка OnControl → reconnect), и переподключение повторит
	// смену адреса и восстановление маршрутов заново.
	if err := c.reapplyRoutes(c.tunnel.Name(), c.interfaceConfig(addr, addr6)); err != nil {
		return fmt.Errorf("client: reapply routes after address change: %w", err)
	}

	c.mu.Lock()
	c.ifaceAddr = addr
	if addr6 != "" {
		c.ifaceAddr6 = addr6
	}
	c.mu.Unlock()

	c.log.Info("server assigned IP", "ip", ip, "mask", mask, "ip6", ip6)
	return nil
}

// applyCertUpdate валидирует полученные сертификаты и атомарно применяет
// их через хранилище. Требует CertStore в Options.
func (c *Client) applyCertUpdate(update *protocol.CertUpdateBody) error {
	if c.opts.CertStore == nil {
		return errors.New("client: cert store not configured, cannot apply cert update")
	}

	// Валидация нового CA.
	newCA, err := parseCertPEM(update.CA)
	if err != nil {
		return fmt.Errorf("client: invalid CA in cert update: %w", err)
	}

	// Валидация нового CA: это должен быть настоящий CA-сертификат
	// (IsCA + BasicConstraints + KeyUsageCertSign), а не листовой. Иначе
	// применение «CA-не-CA» понизило бы уровень доверия следующих handshake.
	if !newCA.IsCA || !newCA.BasicConstraintsValid {
		return fmt.Errorf("client: new CA in cert update is not a CA certificate")
	}
	if newCA.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("client: new CA in cert update cannot sign certificates")
	}

	// Если переданы новый сертификат и ключ — проверяем, что сертификат
	// подписан новым CA, ещё действует и что ключ соответствует
	// публичному ключу сертификата (иначе handshake сломается).
	if len(update.Cert) > 0 {
		leaf, err := parseCertPEM(update.Cert)
		if err != nil {
			return fmt.Errorf("client: invalid client cert in cert update: %w", err)
		}
		if err := crypto.VerifyCertificate(leaf, newCA); err != nil {
			return fmt.Errorf("client: new client cert not signed by new CA: %w", err)
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return fmt.Errorf("client: new client cert invalid period (%s - %s)", leaf.NotBefore, leaf.NotAfter)
		}
		if len(update.Key) > 0 {
			priv, err := parsePrivateKey(update.Key)
			if err != nil {
				return fmt.Errorf("client: invalid private key in cert update: %w", err)
			}
			signer, ok := priv.(stdcrypto.Signer)
			if !ok {
				return fmt.Errorf("client: unsupported private key type %T in cert update", priv)
			}
			// Публичный ключ ключа должен совпадать с публичным ключом
			// сертификата. Сравниваем PKIX-сериализацию (crypto.PublicKey
			// в Go — пустой интерфейс, напрямую Equal не вызвать).
			leafPubDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
			if err != nil {
				return fmt.Errorf("client: marshal cert public key: %w", err)
			}
			signerPubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
			if err != nil {
				return fmt.Errorf("client: marshal key public key: %w", err)
			}
			if !bytes.Equal(leafPubDER, signerPubDER) {
				return fmt.Errorf("client: private key does not match new client cert")
			}
		}
	}

	if err := c.opts.CertStore.ApplyBundle(update.CA, update.Cert, update.Key); err != nil {
		return fmt.Errorf("client: apply cert bundle: %w", err)
	}
	return nil
}

// sendCertAck подтверждает серверу применение обновления.
func (c *Client) sendCertAck() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errors.New("client: no active connection")
	}
	frame, err := protocol.NewControlFrame(protocol.MsgCertAck, nil)
	if err != nil {
		return err
	}
	return c.conn.WriteFrame(frame)
}

// parseCertPEM разбирает первый сертификат из PEM-данных.
func parseCertPEM(pemData []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// parsePrivateKey разбирает приватный ключ из PEM: PKCS#8, PKCS#1 (RSA)
// или SEC1 (ECDSA) — все форматы, которые пишет certutil.WriteKey.
func parsePrivateKey(pemData []byte) (stdcrypto.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported private key format (want PKCS#8, PKCS#1 or SEC1)")
}
