// Package ipc предоставляет JSON-lines протокол поверх именованного
// канала (Windows) или unix socket (Linux) для управления демоном
// vpn-client из процесса tray (vpn-tray).
//
// Протокол: каждый запрос и ответ — одна JSON-строка, завершающаяся \n.
// Трафик только локальный; доступ к каналу ограничен текущим пользователем.
package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Команды, поддерживаемые демоном.
const (
	// CmdStatus возвращает текущее состояние клиента.
	CmdStatus = "status"
	// CmdConnect снимает паузу и (при необходимости) переустанавливает соединение.
	CmdConnect = "connect"
	// CmdDisconnect приостанавливает клиент и разрывает текущее соединение.
	CmdDisconnect = "disconnect"
	// CmdShutdown инициирует корректное завершение демона.
	CmdShutdown = "shutdown"
)

// maxMessageSize ограничивает размер кадра (защита от мусора в канале).
const maxMessageSize = 64 * 1024

// Request — запрос от tray к демону.
type Request struct {
	ID  int64  `json:"id"`
	Cmd string `json:"cmd"`
}

// Status — состояние VPN-клиента.
type Status struct {
	Connected bool   `json:"connected"`
	Paused    bool   `json:"paused"`
	Transport string `json:"transport,omitempty"`
	Server    string `json:"server,omitempty"`
	// Since — время установления текущего соединения (RFC3339),
	// пустое, если соединения нет.
	Since     string `json:"since,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// Response — ответ демона на запрос.
type Response struct {
	ID     int64   `json:"id"`
	Ok     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// writeMessage сериализует v в JSON и пишет как одну строку с завершающим \n.
func writeMessage(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("ipc: marshal: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return err
	}
	return nil
}

// readMessage читает одну JSON-строку из r и десериализует её в v.
// Возвращает io.EOF, если канал закрыт до данных.
func readMessage(r *lineReader, v any) error {
	line, err := r.readLine()
	if err != nil {
		return err
	}
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("ipc: unmarshal %q: %w", truncate(line), err)
	}
	return nil
}

// truncate обрезает строку для сообщений об ошибках.
func truncate(b []byte) string {
	const max = 128
	if len(b) <= max {
		return string(b)
	}
	return string(b[:max]) + "..."
}

// deadlineTimeout — таймаут чтения/записи одного кадра.
const deadlineTimeout = 10 * time.Second

// deadlineFor возвращает дедлайн для conn.SetDeadline: не позже
// локального deadlineTimeout и, если задан, дедлайна контекста.
func deadlineFor(ctx context.Context) time.Time {
	d := time.Now().Add(deadlineTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

// noDeadline — нулевой дедлайн (снять ограничение).
func noDeadline() time.Time { return time.Time{} }
