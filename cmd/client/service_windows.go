//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"

	"vpn/internal/client"
	"vpn/internal/config"
	"vpn/internal/ipc"
	"vpn/internal/winsvc"
	"vpn/pkg/logger"
)

// Размещение файлов службы. ProgramData — машинный каталог, доступный
// LocalSystem (профиль пользователя службе не подходит); раскладку создаёт
// установщик (deploy/windows/product.wxs).
const (
	dataDirName      = "govpn"
	logDirName       = "log"
	logFileName      = "vpn-client.log"
	configFileName   = "client.yaml"
	sampleConfigName = "client-sample.yaml"

	// logMaxBytes — порог ротации лога службы (см. logger.NewRotatingFile).
	logMaxBytes = 10 << 20
)

// serviceDataDir возвращает каталог данных службы: %ProgramData%\govpn.
func serviceDataDir() (string, error) {
	root := os.Getenv("ProgramData")
	if root == "" {
		return "", errors.New("%ProgramData% is not set")
	}
	return filepath.Join(root, dataDirName), nil
}

// runServiceCommand — `vpn-client service`: работа под Service Control
// Manager. Соединение не устанавливается при старте — служба стартует в
// режиме ожидания и подключается только по команде tray «connect».
func runServiceCommand(args []string) error {
	defaultCfg, err := serviceConfigPath()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet(subcommandService, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultCfg, "path to client config")
	ipcPath := fs.String("ipc-path", "", `override IPC pipe path (default: \\.\pipe\vpn-client)`)
	logDir := fs.String("log-dir", "", `directory for the service log (default: %ProgramData%\govpn\log)`)
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Вне SCM ничего не создаём (в частности, каталоги в ProgramData):
	// запуск `vpn-client service` из консоли — ошибка без побочных эффектов.
	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect service mode: %w", err)
	}
	if !inService {
		return winsvc.ErrNotUnderSCM
	}

	if *ipcPath == "" {
		if *ipcPath, err = ipc.DefaultSocketPath(); err != nil {
			return err
		}
	}
	if *logDir == "" {
		if *logDir, err = serviceDataDir(); err != nil {
			return err
		}
		*logDir = filepath.Join(*logDir, logDirName)
	}

	// Рабочая папка службы — System32: относительные пути в конфиге
	// (certs/...) должны считаться от каталога конфига.
	if abs, err := filepath.Abs(*cfgPath); err == nil {
		*cfgPath = abs
	}
	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chdir(filepath.Dir(*cfgPath)); err != nil {
		return fmt.Errorf("chdir to config directory: %w", err)
	}

	// stderr у службы никуда не ведёт: лог пишется в файл.
	logFile, err := logger.NewRotatingFile(filepath.Join(*logDir, logFileName), logMaxBytes)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	defer logFile.Close()
	log := logger.New("info", "text", logFile)

	err = winsvc.Run(func(ctx context.Context, ready func()) error {
		return runService(ctx, *cfgPath, *ipcPath, log, ready)
	}, log)
	if err != nil {
		log.Error("service stopped with error", "error", err)
	}
	return err
}

// serviceConfigPath — конфиг службы по умолчанию:
// %ProgramData%\govpn\client.yaml.
func serviceConfigPath() (string, error) {
	dir, err := serviceDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, configFileName), nil
}

// runService — тело службы. IPC-канал поднимается сразу (ready — SCM
// переводит службу в Running), а клиент создаётся лениво, при первой
// команде tray «connect»: установщик кладёт в ProgramData только образцы
// конфига и сертификатов, и служба должна работать, пока их не заменят.
func runService(ctx context.Context, cfgPath, ipcPath string, log *slog.Logger, ready func()) error {
	lazy := client.NewLazy(ctx, func(context.Context) (*client.Client, error) {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Образец лежит рядом с настоящим конфигом.
				err = fmt.Errorf("%w (start from the sample: %s)", err,
					filepath.Join(filepath.Dir(cfgPath), sampleConfigName))
			}
			return nil, fmt.Errorf("config %s: %w", cfgPath, err)
		}
		if cfg.Client == nil {
			return nil, fmt.Errorf("config %s: client section is required", cfgPath)
		}
		return newClientFromConfig(cfg, log, true)
	}, log)

	opts := runOptions{ipcPath: ipcPath, listen: ipc.ListenService}
	if err := startIPC(ctx, lazy, opts, ready, log); err != nil {
		return err
	}
	// Run клиента останавливается по ctx (client.Lazy); здесь остаётся
	// дождаться остановки службы.
	<-ctx.Done()
	return nil
}
