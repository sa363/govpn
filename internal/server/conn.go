package server

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"time"

	"vpn/internal/auth"
	"vpn/internal/protocol"
	"vpn/internal/router"
	"vpn/internal/transport"
)

// ipSrc извлекает адрес источника из IP-пакета.
func ipSrc(pkt []byte) string {
	switch pktVersion(pkt) {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return net.IP(pkt[12:16]).String()
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return net.IP(pkt[8:24]).String()
	}
	return ""
}

// srcMatches возвращает true, если адрес источника IP-пакета совпадает
// с ожидаемым адресом. Пакеты с пустым или нераспознанным источником
// не пропускаются — их происхождение неизвестно.
func srcMatches(pkt []byte, expected string) bool {
	src := ipSrc(pkt)
	return src != "" && src == expected
}

// srcAllowed возвращает true, если источник пакета совпадает с одним из
// разрешённых адресов клиента (IPv4 или IPv6). Используется анти-спуфингом:
// клиенту с двумя адресами разрешены пакеты и от IPv4-, и от IPv6-адреса.
func srcAllowed(pkt []byte, allowed ...string) bool {
	src := ipSrc(pkt)
	if src == "" {
		return false
	}
	for _, a := range allowed {
		if src == a {
			return true
		}
	}
	return false
}

// releaseIP интерфейс позволяет освободить назначенный клиенту IP-адрес.
type releaseIP interface {
	Release(user *auth.User)
}

// handleConn обрабатывает одно клиентское соединение:
// выполняет TLS handshake (для TCP), аутентификацию по сертификату,
// регистрирует клиента в роутере и передаёт пакеты между
// клиентом и TUN-интерфейсом.
func (s *Server) handleConn(accepted transport.Accepted) {
	defer s.wgConns.Done()
	conn := accepted.Conn
	defer conn.Close()

	// TLS handshake с таймаутом против медленных/неактивных подключений.
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}

	// Для QUIC TLS-состояние доступно сразу; для TCP выполняем handshake здесь.
	state := accepted.TLS
	if state == nil {
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			s.log.Warn("rejecting non-TLS connection", "remote", conn.RemoteAddr().String())
			return
		}
		if err := tlsConn.Handshake(); err != nil {
			s.log.Warn("TLS handshake failed", "remote", conn.RemoteAddr().String(), "error", err)
			return
		}
		st := tlsConn.ConnectionState()
		state = &st
	}

	if len(state.PeerCertificates) == 0 {
		s.log.Warn("no client certificate presented", "remote", conn.RemoteAddr().String())
		return
	}
	cert := state.PeerCertificates[0]

	// Аутентификация по сертификату.
	user, err := s.auth.Authenticate(cert)
	if err != nil {
		s.log.Warn("authentication failed",
			"remote", conn.RemoteAddr().String(),
			"cn", cert.Subject.CommonName,
			"error", err)
		return
	}
	defer s.release(user)

	// Проверяем лимит одновременных подключений.
	s.mu.Lock()
	if s.cfg.MaxClients > 0 && len(s.clients) >= s.cfg.MaxClients {
		s.mu.Unlock()
		s.log.Warn("client limit reached, rejecting", "cn", user.ID)
		return
	}
	s.mu.Unlock()

	cc := &clientConn{id: user.ID, ip: user.IP, certNotAfter: cert.NotAfter}
	pc := protocol.NewProtocolConn(conn, protocol.ProtocolOptions{
		EnableCompression: true,
		KeepAliveInterval: defaultKeepAliveInterval,
		KeepAliveTimeout:  defaultKeepAliveTimeout,
		// Обрабатываем управляющие сообщения клиента: MsgCertAck
		// подтверждает применение обновления сертификатов (используется
		// для надёжного переподключения после cert_push).
		OnControl: func(msgType byte, body []byte) error {
			return s.handleControl(cc, msgType, body)
		},
	})
	cc.pc = pc

	// Буферизующий writer: пакеты от TUN ставятся в очередь и пишутся
	// отдельной горутиной, поэтому медленный клиент не блокирует
	// раздачу пакетов остальным (finding #7: head-of-line blocking).
	qw := newQueuedWriter(pc, s.log)

	client := &router.Client{
		ID:          user.ID,
		IP:          user.IP,
		IP6:         user.IP6,
		Subnet:      user.Subnet,
		Writer:      qw,
		ConnectedAt: user.ConnectedAt,
	}

	if err := s.router.Register(client); err != nil {
		s.log.Warn("failed to register client", "cn", user.ID, "error", err)
		return
	}
	defer s.router.Unregister(user.IP)
	if user.IP6 != nil {
		defer s.router.Unregister(user.IP6)
	}

	s.mu.Lock()
	s.clients[user.ID] = cc
	s.mu.Unlock()
	defer s.removeClient(user.ID)

	// Соединение установлено — снимаем таймаут handshake.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	// Сообщаем клиенту назначенный ему адрес до начала передачи пакетов:
	// клиент применяет его как фактический адрес интерфейса (local_addr из
	// конфига — лишь запрос; пул выдачи может назначить другой адрес).
	// Без этого клиент остался бы на конфиг-адресе и отбрасывал бы пакеты,
	// адресованные назначенному (и сервер — пакеты с чужим source).
	if err := s.sendAssignIP(pc, user); err != nil {
		s.log.Warn("send assigned IP failed", "cn", user.ID, "error", err)
		return
	}

	s.log.Info("client connected",
		"id", user.ID,
		"ip", user.IP.String(),
		"ip6", ipString(user.IP6),
		"remote", conn.RemoteAddr().String(),
		"kex", state.CurveID.String())

	// Если клиент пришёл с сертификатом, срок которого подходит к концу,
	// сразу выдаём ему новый лист: иначе после следующего переподключения
	// (через час/день) handshake упадёт на истёкшем сертификате.
	s.renewClientCertOnConnect(cc)

	// Отправка keep-alive кадров, чтобы соединение переживало
	// NAT/firewall и вовремя обнаруживались мёртвые клиенты.
	stopKeepAlive, err := pc.StartKeepAliveLoop()
	if err == nil {
		defer stopKeepAlive()
	}

	// Основной цикл: пакеты клиента → TUN-интерфейс.
	for {
		packet, err := pc.ReadIPPacket()
		if err != nil {
			break
		}
		// Анти-спуфинг: пакет должен исходить от назначенного клиенту
		// адреса (IPv4 или IPv6). Иначе клиент мог бы подделывать чужой
		// source и атаковать других клиентов или хосты подсети с чужим
		// адресом.
		allowed := []string{user.IP.String()}
		if user.IP6 != nil {
			allowed = append(allowed, user.IP6.String())
		}
		if !srcAllowed(packet, allowed...) {
			s.log.Warn("dropping packet with spoofed source",
				"cn", user.ID, "src", ipSrc(packet), "expected", allowed)
			continue
		}
		if s.log.Enabled(context.Background(), slog.LevelDebug) {
			s.log.Debug("client->tun", "cn", user.ID, "len", len(packet), "ver", pktVersion(packet), "src", ipSrc(packet))
		}
		if _, err := s.tunnel.Write(packet); err != nil {
			s.log.Warn("tun write failed", "cn", user.ID, "error", err)
			break
		}
	}

	s.log.Info("client disconnected", "id", user.ID, "ip", user.IP.String())
}

// handleControl обрабатывает управляющие сообщения клиента.
// MsgCertAck подтверждает применение обновления сертификатов: сервер
// фиксирует порядковый номер, чтобы не переподключать клиента до того,
// как он применил новый комплект (иначе клиент переподключился бы со
// старым/истёкшим сертификатом и был бы отвергнут).
func (s *Server) handleControl(cc *clientConn, msgType byte, _ []byte) error {
	switch msgType {
	case protocol.MsgCertAck:
		cc.ackMu.Lock()
		cc.ackedIter = s.push.iter.Load()
		cc.ackMu.Unlock()
	default:
		// Прочие управляющие сообщения клиента игнорируем.
	}
	return nil
}

// release освобождает IP-адрес, если аутентификатор это поддерживает.
func (s *Server) release(user *auth.User) {
	if r, ok := s.auth.(releaseIP); ok {
		r.Release(user)
	}
}

// removeClient удаляет клиента из таблицы активных соединений.
func (s *Server) removeClient(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.clients, id)
}

// sendAssignIP сообщает клиенту назначенные ему адреса (IPv4 и, если
// настроен, IPv6) и маску подсети управляющим кадром MsgAssignIP.
// Вызывается сразу после аутентификации, до входа в цикл передачи пакетов.
func (s *Server) sendAssignIP(pc *protocol.ProtocolConn, user *auth.User) error {
	ones, _ := user.Subnet.Mask.Size()
	body := &protocol.AssignIPBody{
		IP:   user.IP.String(),
		Mask: ones,
	}
	if user.IP6 != nil {
		ones6, _ := user.Subnet6.Mask.Size()
		body.IP6 = user.IP6.String()
		body.Mask6 = ones6
	}
	data, err := protocol.MarshalAssignIP(body)
	if err != nil {
		return err
	}
	frame, err := protocol.NewControlFrame(protocol.MsgAssignIP, data)
	if err != nil {
		return err
	}
	return pc.WriteFrame(frame)
}
