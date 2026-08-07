// Package main — системный трей для управления VPN-клиентом (vpn-tray).
//
// Windows: полноценный tray-процесс на systray (getlantern/systray),
// управляет демоном vpn-client через IPC (named pipe).
// Linux: заглушка — systray требует CGO/GTK; управление демоном
// выполняется через IPC из скриптов/CLI (см. docs/tray.md).
package main

import (
	"context"
	"fmt"
	"time"

	"vpn/internal/ipc"
)

// pollTimeout — таймаут одного запроса к демону. Если демон не отвечает
// (например, ещё стартует), tray считает его недоступным и повторит.
const pollTimeout = 2 * time.Second

// dialIPC подключается к IPC-каналу демона.
func dialIPC(ctx context.Context, path string) (*ipc.Client, error) {
	conn, err := ipc.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	return ipc.NewClient(conn), nil
}

// queryStatus запрашивает у демона текущее состояние.
// Возвращает nil при любой ошибке канала/ответа.
func queryStatus(path string) (*ipc.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pollTimeout)
	defer cancel()

	cli, err := dialIPC(ctx, path)
	if err != nil {
		return nil, err
	}
	defer cli.Close()

	resp, err := cli.Do(ctx, ipc.CmdStatus)
	if err != nil {
		return nil, err
	}
	if !resp.Ok {
		return nil, fmt.Errorf("daemon: %s", resp.Error)
	}
	return resp.Status, nil
}

// sendCmd отправляет команду демону и возвращает его новое состояние.
func sendCmd(path, cmd string) (*ipc.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pollTimeout)
	defer cancel()

	cli, err := dialIPC(ctx, path)
	if err != nil {
		return nil, err
	}
	defer cli.Close()

	resp, err := cli.Do(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if !resp.Ok {
		return nil, fmt.Errorf("daemon: %s", resp.Error)
	}
	return resp.Status, nil
}
