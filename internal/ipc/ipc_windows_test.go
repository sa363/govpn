//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var testPipeCounter atomic.Uint64

// testSocketPath возвращает уникальное имя named pipe: IPC на Windows
// работает через \\.\pipe\..., файловый путь (как на Unix) недопустим.
func testSocketPath(t *testing.T) string {
	t.Helper()
	n := testPipeCounter.Add(1)
	return fmt.Sprintf(`\\.\pipe\vpn-test-%d-%d`, os.Getpid(), n)
}

// socketPathOf возвращает адрес listener'а (имя named pipe) для Dial.
func socketPathOf(t *testing.T, ln net.Listener) string {
	t.Helper()
	return ln.Addr().String()
}

// daclGrants сообщает, есть ли в DACL разрешающая запись для SID с правами
// не ниже want. Записи обходятся вручную: x/sys не даёт методов обхода ACL.
func daclGrants(t *testing.T, sddl, wantSID string, want uint32) bool {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL of %q: %v", sddl, err)
	}

	// Записи начинаются сразу за заголовком ACL (8 байт); DACL вернул
	// абсолютный дескриптор, поэтому доступ к записям — по указателю на ACL.
	offset := uintptr(8)
	for i := 0; i < int(dacl.AceCount); i++ {
		ace := (*windows.ACCESS_ALLOWED_ACE)(unsafe.Pointer(uintptr(unsafe.Pointer(dacl)) + offset))
		size := uintptr(ace.Header.AceSize)
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE {
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.String() == wantSID && uint32(ace.Mask)&want == want {
				return true
			}
		}
		offset += size
	}
	return false
}

// pipeClientMask — права, которые запрашивает клиент канала (vpn-tray):
// чтение и запись. В SDDL это GRGW — родовые права; в права конкретного
// объекта их отображает система при проверке доступа.
var pipeClientMask = uint32(windows.GENERIC_READ | windows.GENERIC_WRITE)

// TestServiceSDDLAllowsInteractiveUsers: ACL канала службы обязан
// разрешать чтение и запись интерактивным пользователям — иначе vpn-tray
// обычного (не повышенного) пользователя получит отказ. Проверяется по
// дескриптору безопасности, а не подключением: работает в любом сеансе,
// включая CI, где тест и так ушёл бы через запись администратора.
func TestServiceSDDLAllowsInteractiveUsers(t *testing.T) {
	const interactive = "S-1-5-4" // IU
	if !daclGrants(t, ServiceSDDL, interactive, pipeClientMask) {
		t.Fatalf("ServiceSDDL %q has no allow ACE granting read+write to interactive users", ServiceSDDL)
	}
}

// TestUserSDDLExcludesInteractiveUsers: ACL портативного режима (демон
// запущен tray текущего пользователя) не открывает канал всем
// интерактивным пользователям — только самому пользователю.
func TestUserSDDLExcludesInteractiveUsers(t *testing.T) {
	sddl, err := sddlForCurrentUser()
	if err != nil {
		t.Skipf("cannot resolve current user SID: %v", err)
	}
	if daclGrants(t, sddl, "S-1-5-4", pipeClientMask) {
		t.Fatalf("user SDDL %q must not grant access to all interactive users", sddl)
	}
}

// TestServiceListenRoundtrip: канал с ACL службы принимает подключение и
// отвечает на запрос — как это делает vpn-tray пользователя.
func TestServiceListenRoundtrip(t *testing.T) {
	path := testSocketPath(t)
	ln, err := ListenService(path)
	if err != nil {
		t.Fatalf("ListenService(%q): %v", path, err)
	}
	t.Cleanup(func() { ln.Close() })

	srv := NewServer(ln, HandlerFunc(func(req Request) Response {
		return Response{ID: req.ID, Ok: true, Status: &Status{Paused: true}}
	}), nil)
	srv.Start()
	defer srv.Close()

	conn, err := Dial(context.Background(), path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	resp, err := NewClient(conn).Do(context.Background(), CmdStatus)
	if err != nil {
		t.Fatalf("Do(status): %v", err)
	}
	if !resp.Ok || resp.Status == nil || !resp.Status.Paused {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
