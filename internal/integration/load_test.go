// Нагрузочный тест: 120 одновременных клиентов, трафик в обе стороны.
package integration

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"vpn/internal/protocol"
	vtls "vpn/internal/tls"
	"vpn/internal/transport"
)

// TestLoadManyClients поднимает 120 одновременных клиентов поверх реального
// mTLS (по TCP и по QUIC) и проверяет полный цикл трафика в обе стороны:
//
//   - клиент → сервер: каждый клиент шлёт пакет «в интернет», все пакеты
//     должны дойти до TUN сервера (с проверкой содержимого каждого);
//   - сервер → клиент: каждому клиенту доставляется его собственный пакет
//     из «интернета» (сверка payload).
//
// Используется один валидный клиентский сертификат для всех соединений:
// пул адресов и роутер ключуются по IP, а не по CN. Порядок подключения
// последовательный, поэтому i-й клиент (0-based) получает IP 10.0.0.(2+i)
// из пула — это позволяет адресовать каждого клиента на серверной стороне.
func TestLoadManyClients(t *testing.T) {
	for _, tc := range []struct{ name, transport string }{
		{"tcp", "tcp"},
		{"quic", "quic"},
	} {
		t.Run(tc.name, func(t *testing.T) { testLoadManyClients(t, tc.transport) })
	}
}

func testLoadManyClients(t *testing.T, transportMode string) {
	const nClients = 120
	_, caFile, srvCert, srvKey, cliCert, cliKey := testPKI(t)
	_, route, srvTUN, addr := startTestServer(t, caFile, srvCert, srvKey, 150, transportMode)

	clientTLS, err := vtls.NewClientTLSConfig(cliCert, cliKey, caFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}

	conns := make([]*protocol.ProtocolConn, 0, nClients)
	defer func() {
		for _, pc := range conns {
			_ = pc.Close()
		}
	}()

	// Последовательное подключение с ожиданием регистрации каждого клиента:
	// гарантирует предсказуемый порядок выдачи IP из пула.
	for i := 0; i < nClients; i++ {
		var raw net.Conn
		var dialErr error
		if transportMode == "quic" {
			raw, dialErr = transport.DialQUIC(context.Background(), addr, clientTLS, 10*time.Second)
		} else {
			raw, dialErr = transport.DialTCP(addr, clientTLS, 10*time.Second)
		}
		if dialErr != nil {
			t.Fatalf("client %d dial: %v", i, dialErr)
		}
		pc := protocol.NewProtocolConn(raw, protocol.ProtocolOptions{
			EnableCompression: true,
			KeepAliveInterval: 5 * time.Second,
			KeepAliveTimeout:  15 * time.Second,
		})
		// Hello-кадр: для QUIC делает поток видимым серверу (AcceptStream).
		if err := pc.SendKeepAlive(); err != nil {
			t.Fatalf("client %d hello: %v", i, err)
		}
		conns = append(conns, pc)
		waitForClient(t, route, i+1)
	}

	if n := route.ClientCount(); n != nClients {
		t.Fatalf("registered %d clients, want %d", n, nClients)
	}

	// --- Клиент → Сервер: все клиенты одновременно пишут по одному пакету.
	var wg sync.WaitGroup
	errCh := make(chan error, nClients)
	for i, pc := range conns {
		pkt := ipv4Packet(fmt.Sprintf("10.0.0.%d", i+2), "8.8.8.8", 1,
			[]byte(fmt.Sprintf("c2s-%d", i)))
		wg.Add(1)
		go func(pc *protocol.ProtocolConn, pkt []byte) {
			defer wg.Done()
			if err := pc.WriteIPPacket(pkt); err != nil {
				errCh <- fmt.Errorf("client write: %w", err)
			}
		}(pc, pkt)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	got := make(map[string]bool, nClients)
	for i := 0; i < nClients; i++ {
		pkt := drainWithTimeout(t, srvTUN, 10*time.Second)
		got[string(pkt[20:])] = true
	}
	for i := 0; i < nClients; i++ {
		if !got[fmt.Sprintf("c2s-%d", i)] {
			t.Errorf("server TUN missing packet c2s-%d", i)
		}
	}

	// --- Сервер → Клиент: каждому клиенту доставляется его ответный пакет.
	for i, pc := range conns {
		pkt := ipv4Packet("8.8.8.8", fmt.Sprintf("10.0.0.%d", i+2), 1,
			[]byte(fmt.Sprintf("s2c-%d", i)))
		srvTUN.inject(pkt)

		if err := pc.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("client %d: set deadline: %v", i, err)
		}
		gotPkt, err := pc.ReadIPPacket()
		_ = pc.SetReadDeadline(time.Time{})
		if err != nil {
			t.Fatalf("client %d: read packet: %v", i, err)
		}
		if !bytes.Equal(gotPkt, pkt) {
			t.Fatalf("client %d: got %d bytes, want %d bytes", i, len(gotPkt), len(pkt))
		}
	}
}
