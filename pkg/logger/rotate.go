package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// RotatingFile — файл лога с ротацией по размеру. Когда очередная запись
// выводит размер файла за maxBytes, текущий файл переименовывается в
// <path>.1 (предыдущий .1 заменяется), и запись продолжается в новый файл.
//
// Нужен долгоживущим процессам (служба Windows): при «подключён, но сервер
// недоступен» клиент пишет предупреждение каждые несколько секунд, и без
// ротации файл рос бы неограниченно.
type RotatingFile struct {
	mu       sync.Mutex
	path     string
	backup   string
	maxBytes int64
	size     int64
	f        *os.File
}

// NewRotatingFile открывает файл лога для дозаписи, создавая родительские
// каталоги. maxBytes — порог ротации; неположительное значение отключает
// ротацию.
func NewRotatingFile(path string, maxBytes int64) (*RotatingFile, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat log file: %w", err)
	}
	return &RotatingFile{
		path:     path,
		backup:   path + ".1",
		maxBytes: maxBytes,
		size:     st.Size(),
		f:        f,
	}, nil
}

// Write дописывает данные в лог, ротируя файл при превышении порога.
// Реализует io.Writer; безопасна для одновременных вызовов.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Ротируем, только если файл уже не пуст: запись больше порога в пустом
	// файле не вызывает ротацию на каждой записи.
	if r.maxBytes > 0 && r.size > 0 && r.size+int64(len(p)) > r.maxBytes {
		if err := r.rotate(); err != nil {
			// Не удалось (например, файл занят просмотрщиком) — пишем дальше
			// в тот же файл: потеря лога хуже превышения порога.
			fmt.Fprintf(os.Stderr, "logger: rotate %s: %v\n", r.path, err)
		}
	}

	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// Close закрывает файл лога.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}

// rotate закрывает текущий файл и переносит его в .1. Вызывается под r.mu.
func (r *RotatingFile) rotate() error {
	// Файл нужно закрыть до переименования: на Windows занятый файл не
	// переименовывается. После ошибки снова открываем тот же файл.
	path := r.path
	_ = r.f.Close()
	if err := os.Rename(path, r.backup); err != nil {
		f, reopenErr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if reopenErr != nil {
			return fmt.Errorf("rename to %s: %w (reopen: %v)", r.backup, err, reopenErr)
		}
		r.f = f
		return fmt.Errorf("rename to %s: %w", r.backup, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create new log file: %w", err)
	}
	r.f = f
	r.size = 0
	return nil
}
