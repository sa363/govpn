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
	if s.cfg.CertPushEnabled() && s.cfg.CAKeyFile != "" {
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
	if !s.cfg.CertPushEnabled() {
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
// всем подключённым клиентам. Предполагается, что store уже перечитан
// (см. ReloadCerts/Rotate/PushCerts).
func (s *Server) pushLeafCerts() error {
	// Снимаем снимок клиентов под мьютексом, рассылаем вне его.
	s.mu.Lock()
	clients := make([]*clientConn, 0, len(s.clients))
	for _, c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()
	return s.pushLeafCertsTo(clients)
}

// pushLeafCertsTo выпускает новые листовые сертификаты и рассылает их
// указанным клиентам (всем или только тем, у кого сертификат истекает).
func (s *Server) pushLeafCertsTo(clients []*clientConn) error {
	if s.store == nil {
		return errors.New("server: cert store is not set (SetCertStore)")
	}
	if !s.cfg.CertPushEnabled() {
		return errors.New("server: cert_push is disabled in config")
	}
	if s.cfg.CAKeyFile == "" {
		return errors.New("server: ca_key_file is required for cert push")
	}

	// 1. Читаем CA и ключ для выпуска листовых сертификатов.
	caCert, caKey, err := loadCAKey(s.cfg.CAFile, s.cfg.CAKeyFile)
	if err != nil {
		return err
	}

	validity := s.clientLeafValidity()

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
		go s.scheduleReconnect(clients, iter)
	}
	return nil
}

// leafValidity — срок серверного листа, выпускаемого при самопродлении.
func (s *Server) leafValidity() time.Duration {
	if s.cfg.LeafValidity > 0 {
		return s.cfg.LeafValidity
	}
	return crypto.DefaultLeafValidity
}

// clientLeafValidity — срок клиентских листов, выпускаемых cert_push.
// По умолчанию 30 дней: клиент может быть офлайн дольше серверного листа.
// От leaf_validity не зависит — тот задаёт срок только серверного листа.
func (s *Server) clientLeafValidity() time.Duration {
	if s.cfg.ClientLeafValidity > 0 {
		return s.cfg.ClientLeafValidity
	}
	return crypto.DefaultClientLeafValidity
}

// renewThreshold — за сколько до истечения продлевать сертификат.
// По умолчанию — треть срока: серверный лист на 24ч продлевается после
// 16ч работы, клиентский на 30 дней — после 20 дней.
func (s *Server) renewThreshold(validity time.Duration) time.Duration {
	if s.renewBefore > 0 {
		return s.renewBefore
	}
	return validity / 3
}

// certNeedsRenewal сообщает, истекает ли сертификат в пределах порога
// продления. Нулевое время (срок неизвестен) не продлевается.
func (s *Server) certNeedsRenewal(notAfter time.Time, validity time.Duration) bool {
	if notAfter.IsZero() {
		return false
	}
	return time.Until(notAfter) <= s.renewThreshold(validity)
}

// autoRenewCerts продлевает листовые сертификаты по сроку действия, даже
// если файлы на диске не менялись. Без этого после 24 часов (срок листа
// по умолчанию) сервер предъявлял бы истёкший сертификат, а клиентские
// сертификаты отвергались бы на handshake — соединение не восстановилось бы.
func (s *Server) autoRenewCerts() {
	if err := s.renewServerCertIfNeeded(); err != nil {
		s.log.Warn("auto-renew server certificate failed", "error", err)
	}
	if err := s.renewClientCertsIfNeeded(); err != nil {
		s.log.Warn("auto-renew client certificates failed", "error", err)
	}
}

// renewServerCertIfNeeded перевыпускает собственный серверный сертификат
// от текущего CA с прежними SAN, если до истечения осталось меньше порога.
// Требует ca_key_file: без ключа CA продлить сертификат невозможно.
func (s *Server) renewServerCertIfNeeded() error {
	if s.store == nil {
		return nil
	}
	// Публичный сертификат (ACME) продлевает внешний клиент: сервер не
	// должен перевыпускать его от приватного CA, иначе handshake сломается.
	if !s.cfg.CertAutoRenewEnabled() {
		return nil
	}
	leaf := s.store.LeafCertificate()
	if leaf == nil || !s.certNeedsRenewal(leaf.NotAfter, s.leafValidity()) {
		return nil
	}
	if s.cfg.CAKeyFile == "" {
		// Без ключа CA перевыпуск невозможен; предупреждение выводится
		// один раз при старте, а не на каждом тике.
		return nil
	}

	caCert, caKey, err := loadCAKey(s.cfg.CAFile, s.cfg.CAKeyFile)
	if err != nil {
		return err
	}

	validity := s.leafValidity()
	cert, err := crypto.GenerateServerCertSANs(
		caCert, caKey, leaf.Subject.CommonName, leaf.DNSNames, leaf.IPAddresses, validity)
	if err != nil {
		return fmt.Errorf("generate server cert: %w", err)
	}
	certPEM, keyPEM, err := crypto.CertToPEM(cert)
	if err != nil {
		return fmt.Errorf("serialize server cert: %w", err)
	}
	if err := s.store.ApplyLeaf(certPEM, keyPEM); err != nil {
		return fmt.Errorf("write renewed server cert: %w", err)
	}

	s.log.Info("server certificate auto-renewed",
		"cn", leaf.Subject.CommonName,
		"validity", validity.String())
	return nil
}

// renewClientCertsIfNeeded рассылает новые листы подключённым клиентам,
// чей сертификат истекает в пределах порога продления.
func (s *Server) renewClientCertsIfNeeded() error {
	if !s.cfg.CertPushEnabled() || s.cfg.CAKeyFile == "" {
		return nil
	}

	expiring := s.expiringClients()
	if len(expiring) == 0 {
		return nil
	}
	return s.pushLeafCertsTo(expiring)
}

// expiringClients возвращает снимок подключённых клиентов, чей сертификат
// пора продлить.
func (s *Server) expiringClients() []*clientConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	expiring := make([]*clientConn, 0)
	for _, cc := range s.clients {
		if s.certNeedsRenewal(cc.certNotAfter, s.clientLeafValidity()) {
			expiring = append(expiring, cc)
		}
	}
	return expiring
}

// renewClientCertOnConnect выдаёт свежий лист клиенту, который подключился
// с сертификатом, близким к истечению (например, после долгого офлайна).
// Выполняется в отдельной горутине, чтобы не задерживать handshake.
func (s *Server) renewClientCertOnConnect(cc *clientConn) {
	if !s.cfg.CertPushEnabled() || s.cfg.CAKeyFile == "" {
		return
	}
	if !s.certNeedsRenewal(cc.certNotAfter, s.clientLeafValidity()) {
		return
	}
	go func() {
		if err := s.pushLeafCertsTo([]*clientConn{cc}); err != nil {
			s.log.Warn("renew client cert on connect failed", "client", cc.id, "error", err)
		}
	}()
}

// scheduleReconnect ждёт, пока клиенты подтвердят применение обновления
// (MsgCertAck), затем просит их переподключиться. Ожидание ограничено
// reconnectDelay: клиенты, не успевшие подтвердить (медленные, потерявшие
// кадр), всё равно переподключаются — но уже с новыми сертификатами,
// если успели применить обновление.
func (s *Server) scheduleReconnect(clients []*clientConn, iter uint64) {
	deadline := time.Now().Add(s.reconnectDelay)
	for _, cc := range clients {
		for {
			cc.ackMu.Lock()
			acked := cc.ackedIter >= iter
			cc.ackMu.Unlock()
			if acked || time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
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
				continue
			}
			// Файлы не менялись, но срок листовых сертификатов мог
			// подойти к концу — продлеваем их самостоятельно.
			s.autoRenewCerts()
		}
	}
}

// loadCAKey читает сертификат и ключ CA с диска. Ключ принимается в
// форматах PKCS#8, PKCS#1 (RSA) или SEC1 (ECDSA) — как пишет
// certutil.WriteKey. Возвращает ECDSA-ключ (CA в этом проекте — EC P-256).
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
	key, err := parseCAKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("server: parse CA key: %w", err)
	}
	return caCert, key, nil
}

// parseCAKey разбирает приватный ключ CA из DER: PKCS#8, PKCS#1 (RSA)
// или SEC1 (ECDSA). Возвращает ECDSA-ключ; RSA/PKCS#8-ключи отклоняются,
// так как выпуск листовых сертификатов в этом проекте использует ECDSA.
func parseCAKey(der []byte) (*ecdsa.PrivateKey, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if ec, ok := k.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, errors.New("CA key is not ECDSA (PKCS#8)")
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return nil, fmt.Errorf("CA key is RSA, want ECDSA (modulus %d bits)", k.N.BitLen())
	}
	return nil, errors.New("unsupported CA key format (want PKCS#8, PKCS#1 or SEC1)")
}
