package server

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"vpn/internal/protocol"
	vtls "vpn/internal/tls"
	"vpn/pkg/crypto"
)

// certReloader позволяет перечитать CA и CRL после ротации.
type certReloader interface {
	ReloadCA() error
}

// pushState отслеживает порядковый номер рассылки сертификатов.
type pushState struct {
	iter atomic.Uint64
}

// SetCertStore подключает к серверу хранилище сертификатов (hot-reload).
// Вызывается перед Start(). Без него автоматическая ротация отключена.
func (s *Server) SetCertStore(store *vtls.CertStore) {
	s.store = store
}

// defaultReconnectDelay — пауза между рассылкой сертификатов и командой
// переподключения (даёт клиентам время применить обновление).
const defaultReconnectDelay = 2 * time.Second

// ReloadCerts перечитывает серверный сертификат, CA и CRL с диска
// (CertStore) и обновляет аутентификатор (ReloadCA). Не требует
// cert_push и ca_key_file: это путь ротации серверного сертификата
// и/или CA без рассылки клиентских листовых.
func (s *Server) ReloadCerts() error {
	if s.store == nil {
		return errors.New("server: cert store is not set (SetCertStore)")
	}
	if _, err := s.store.RefreshIfChanged(); err != nil {
		return fmt.Errorf("server: reload cert store: %w", err)
	}
	// Аутентификатор перечитывает CA и CRL: после ротации CA новые
	// клиентские сертификаты будут приниматься.
	if r, ok := s.auth.(certReloader); ok {
		if err := r.ReloadCA(); err != nil {
			return fmt.Errorf("server: reload auth CA: %w", err)
		}
	}
	return nil
}

// Rotate — единая точка входа ротации сертификатов (SIGUSR1, watchCerts).
// Всегда перечитывает серверный сертификат/CA/CRL; при включённом
// cert_push (и заданном ca_key_file) дополнительно выпускает и
// рассылает клиентам новые листовые сертификаты.
func (s *Server) Rotate() error {
	if err := s.ReloadCerts(); err != nil {
		return err
	}
	if s.cfg.CertPush && s.cfg.CAKeyFile != "" {
		return s.pushLeafCerts()
	}
	return nil
}

// PushCerts выпускает новые листовые сертификаты для всех подключённых
// клиентов от текущего CA и рассылает их по управляющим кадрам,
// после чего просит клиентов переподключиться. Требует cert_push и
// ca_key_file. Перед рассылкой перечитывает серверный сертификат/CA.
func (s *Server) PushCerts() error {
	if s.store == nil {
		return errors.New("server: cert store is not set (SetCertStore)")
	}
	if !s.cfg.CertPush {
		return errors.New("server: cert_push is disabled in config")
	}
	if s.cfg.CAKeyFile == "" {
		return errors.New("server: ca_key_file is required for cert push")
	}

	// Перечитываем собственный сертификат, CA и CRL с диска.
	if err := s.ReloadCerts(); err != nil {
		return err
	}
	return s.pushLeafCerts()
}

// pushLeafCerts выпускает и рассылает клиентские листовые сертификаты
// подключённым клиентам от текущего CA. Предполагается, что store уже
// перечитан (см. ReloadCerts/Rotate/PushCerts).
func (s *Server) pushLeafCerts() error {
	// 1. Читаем CA и ключ для выпуска листовых сертификатов.
	caCert, caKey, err := loadCAKey(s.cfg.CAFile, s.cfg.CAKeyFile)
	if err != nil {
		return err
	}

	validity := s.cfg.LeafValidity
	if validity <= 0 {
		validity = crypto.DefaultLeafValidity
	}

	// 2. Снимаем снимок клиентов под мьютексом, рассылаем вне его.
	s.mu.Lock()
	clients := make([]*clientConn, 0, len(s.clients))
	for _, c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()

	iter := s.push.iter.Add(1)
	pushed := 0
	for _, cc := range clients {
		leaf, err := crypto.GenerateClientCertValidity(caCert, caKey, cc.id, validity)
		if err != nil {
			s.log.Warn("generate client cert failed", "client", cc.id, "error", err)
			continue
		}
		certPEM, keyPEM, err := crypto.CertToPEM(leaf)
		if err != nil {
			s.log.Warn("serialize client cert failed", "client", cc.id, "error", err)
			continue
		}

		body, err := protocol.MarshalCertUpdate(&protocol.CertUpdateBody{
			Iter: iter,
			CA:   s.store.CAPEM(),
			Cert: certPEM,
			Key:  keyPEM,
		})
		if err != nil {
			s.log.Warn("marshal cert update failed", "client", cc.id, "error", err)
			continue
		}

		frame, ferr := protocol.NewControlFrame(protocol.MsgCertUpdate, body)
		if ferr != nil {
			s.log.Warn("marshal cert update frame failed", "client", cc.id, "error", ferr)
			continue
		}
		if err := cc.pc.WriteFrame(frame); err != nil {
			s.log.Warn("push cert update failed", "client", cc.id, "error", err)
			continue
		}
		pushed++
	}

	s.log.Info("certificates pushed",
		"iter", iter,
		"pushed", pushed,
		"total", len(clients))

	// 3. Через паузу просим клиентов переподключиться. Запускаем в
	// отдельной горутине, чтобы pushLeafCerts не блокировал вызов.
	if pushed > 0 {
		go s.scheduleReconnect(clients)
	}
	return nil
}

// scheduleReconnect отправляет MsgReconnect всем клиентам после паузы.
func (s *Server) scheduleReconnect(clients []*clientConn) {
	time.Sleep(s.reconnectDelay)
	for _, cc := range clients {
		frame, err := protocol.NewControlFrame(protocol.MsgReconnect, nil)
		if err != nil {
			s.log.Warn("build reconnect frame failed", "client", cc.id, "error", err)
			continue
		}
		if err := cc.pc.WriteFrame(frame); err != nil {
			s.log.Warn("send reconnect failed", "client", cc.id, "error", err)
		}
	}
}

// watchCerts периодически проверяет файлы сертификатов и при изменениях
// запускает автоматическую ротацию. Останавливается по закрытию сервера.
func (s *Server) watchCerts() {
	defer s.wg.Done()

	interval := s.cfg.CertWatchInterval
	if interval <= 0 {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closed:
			return
		case <-ticker.C:
			changed, err := s.store.RefreshIfChanged()
			if err != nil {
				s.log.Warn("cert watch failed", "error", err)
				continue
			}
			if changed {
				s.log.Info("certificate files changed, rotating certificates")
				if err := s.Rotate(); err != nil {
					s.log.Warn("auto cert rotation failed", "error", err)
				}
			}
		}
	}
}

// loadCAKey читает сертификат и ключ CA с диска.
func loadCAKey(caFile, keyFile string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, fmt.Errorf("server: read CA file: %w", err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return nil, nil, errors.New("server: no PEM block in CA file")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("server: parse CA certificate: %w", err)
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("server: read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("server: no PEM block in CA key file")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("server: parse CA key: %w", err)
	}
	return caCert, key, nil
}
