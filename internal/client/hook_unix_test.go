//go:build !windows
// +build !windows

package client

import (
	"bytes"
	"strings"
	"testing"

	"vpn/pkg/logger"
)

// TestRunHookDoesNotLogCommand проверяет, что команда post_up не попадает
// в журнал: она может содержать секреты (ключи, пароли). Проверяется
// как успешный запуск, так и случай ошибки.
func TestRunHookDoesNotLogCommand(t *testing.T) {
	tests := []struct {
		name      string
		cmd       string
		wantError bool
	}{
		{"успешный запуск", "exit 0", false},
		{"ошибка хука", "exit 42", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := &Client{log: logger.New("info", "text", &buf)}

			err := c.runHook(tt.cmd)
			if (err != nil) != tt.wantError {
				t.Fatalf("runHook(%q) error = %v, wantError = %v", tt.cmd, err, tt.wantError)
			}

			logText := buf.String()
			if strings.Contains(logText, tt.cmd) {
				t.Fatalf("log leaks hook command %q: %q", tt.cmd, logText)
			}
			if !strings.Contains(logText, "running post_up hook") {
				t.Fatalf("expected hook message in log, got: %q", logText)
			}
		})
	}
}
