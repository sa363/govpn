//go:build windows

package ipc

import (
	"context"
	"net"
	"os/user"

	winio "github.com/Microsoft/go-winio"
)

// DefaultSocketPath возвращает имя named pipe демона
// (\\.\pipe\vpn-client). Доступ к каналу ограничивается текущим
// пользователем через SecurityDescriptor (см. Listen).
func DefaultSocketPath() (string, error) {
	return `\\.\pipe\vpn-client`, nil
}

// sddlForCurrentUser строит SDDL, разрешающий доступ к каналу только
// текущему пользователю и системе: без этого дефолтный ACL named pipe
// даёт анонимный read-доступ, что недопустимо для IPC с командами
// shutdown/connect.
func sddlForCurrentUser() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	sid, err := winio.LookupSidByName(u.Username)
	if err != nil {
		return "", err
	}
	return "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + sid + ")", nil
}

// Listen создаёт named pipe listener с ACL текущего пользователя.
func Listen(socketPath string) (net.Listener, error) {
	sddl, err := sddlForCurrentUser()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(socketPath, &winio.PipeConfig{
		SecurityDescriptor: sddl,
	})
}

// Dial подключается к named pipe демона. DialPipeContext сам повторяет
// попытку каждые 10 мс до дедлайна контекста — удобно, когда демон
// только запускается tray-процессом.
func Dial(ctx context.Context, socketPath string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, socketPath)
}
