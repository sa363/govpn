package ipc

import (
	"context"
	"errors"
	"net"
	"sync"
)

// Client — IPC-клиент поверх установленного соединения.
// Потокобезопасен: вызовы Do сериализуются, ответы сопоставляются по ID.
type Client struct {
	conn net.Conn
	r    *lineReader
	ids  idGen
	mu   sync.Mutex // сериализует запись/чтение (один канал, ответы по порядку)
}

// NewClient создаёт клиента поверх установленного соединения.
func NewClient(conn net.Conn) *Client {
	return &Client{conn: conn, r: newLineReader(conn)}
}

// Do отправляет запрос и ожидает ответ с тем же ID.
func (c *Client) Do(ctx context.Context, cmd string) (Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	req := Request{ID: c.ids.next(), Cmd: cmd}

	// Таймаут на обмен: демон может быть в состоянии переподключения,
	// но обязан отвечать на status/connect/disconnect быстро.
	_ = c.conn.SetDeadline(deadlineFor(ctx))
	defer c.conn.SetDeadline(noDeadline())

	if err := writeMessage(c.conn, req); err != nil {
		return Response{}, err
	}

	var resp Response
	if err := readMessage(c.r, &resp); err != nil {
		return Response{}, err
	}
	if resp.ID != req.ID {
		return Response{}, errors.New("ipc: response id mismatch")
	}
	return resp, nil
}

// Close закрывает соединение.
func (c *Client) Close() error { return c.conn.Close() }
