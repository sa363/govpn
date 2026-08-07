package ipc

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// listenTest создаёт unix-socket listener во временной директории
// (кросс-платформенный тест: unix socket доступен на Linux CI).
func listenTest(t *testing.T) net.Listener {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vpn-test.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatalf("Listen(%q): %v", path, err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestStatusRoundtrip(t *testing.T) {
	ln := listenTest(t)

	// Сервер: отдаёт фиксированный статус.
	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		return Response{ID: req.ID, Ok: true, Status: &Status{
			Connected: true,
			Transport: "quic",
			Server:    "vpn.example.com:8443",
			Since:     time.Now().UTC().Format(time.RFC3339),
		}}
	}), nil)
	srv.Start()
	defer srv.Close()

	conn, err := Dial(context.Background(), socketPathOf(t, ln))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	cli := NewClient(conn)
	resp, err := cli.Do(context.Background(), CmdStatus)
	if err != nil {
		t.Fatalf("Do(status): %v", err)
	}
	if !resp.Ok || resp.Status == nil {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if !resp.Status.Connected || resp.Status.Transport != "quic" {
		t.Fatalf("unexpected status: %+v", resp.Status)
	}
}

func TestUnknownCommand(t *testing.T) {
	ln := listenTest(t)
	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		return Response{ID: req.ID, Ok: false, Error: "unknown command"}
	}), nil)
	srv.Start()
	defer srv.Close()

	conn, err := Dial(context.Background(), socketPathOf(t, ln))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	resp, err := NewClient(conn).Do(context.Background(), "bogus")
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Ok || resp.Error == "" {
		t.Fatalf("expected error response, got %+v", resp)
	}
}

func TestMultipleRequests(t *testing.T) {
	ln := listenTest(t)
	var calls int
	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		calls++
		return Response{ID: req.ID, Ok: true}
	}), nil)
	srv.Start()
	defer srv.Close()

	conn, err := Dial(context.Background(), socketPathOf(t, ln))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	cli := NewClient(conn)
	for i := 0; i < 5; i++ {
		if _, err := cli.Do(context.Background(), CmdStatus); err != nil {
			t.Fatalf("Do #%d: %v", i, err)
		}
	}
	if calls != 5 {
		t.Fatalf("expected 5 handler calls, got %d", calls)
	}
}

func TestCloseUnblocksDial(t *testing.T) {
	ln := listenTest(t)
	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		return Response{ID: req.ID, Ok: true}
	}), nil)
	srv.Start()

	// Закрытие сервера не должно вешать: клиент получает ошибку.
	conn, err := Dial(context.Background(), socketPathOf(t, ln))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	srv.Close()

	cli := NewClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := cli.Do(ctx, CmdStatus); err == nil {
		t.Fatal("expected error after server close, got nil")
	}
}

func TestServerCloseUnblocksAccept(t *testing.T) {
	ln := listenTest(t)
	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		return Response{ID: req.ID, Ok: true}
	}), nil)
	srv.Start()

	done := make(chan struct{})
	go func() {
		srv.Close() // не должен заблокироваться на Accept
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Close() blocked on Accept")
	}
}

// socketPathOf извлекает путь из unix listener'а для Dial.
func socketPathOf(t *testing.T, ln net.Listener) string {
	t.Helper()
	addr := ln.Addr().String()
	if !strings.HasPrefix(addr, "@") && !strings.HasPrefix(addr, "/") {
		t.Fatalf("unexpected listener addr %q", addr)
	}
	return addr
}
