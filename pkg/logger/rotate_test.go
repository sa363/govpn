package logger

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// tempDir — как t.TempDir, но удаление каталога повторяется. На Windows
// только что закрытый файл на мгновение может удерживать антивирус или
// индексатор: запись каталога остаётся «ожидающей удаления», и одноразовый
// RemoveAll завершается ERROR_DIR_NOT_EMPTY — тест падал бы примерно в
// каждом десятом прогоне, хотя проверяемый код ни при чём.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "govpn-logger-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		for attempt := 0; ; attempt++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			if attempt == 20 {
				t.Errorf("remove temp dir %s: %v", dir, err)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}

// logLines возвращает n строк фиксированной длины «line NN\n».
func logLines(from, to int) string {
	var b bytes.Buffer
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "line %02d\n", i)
	}
	return b.String()
}

// TestRotatingFileRotatesBySize: при превышении порога текущий файл
// переносится в .1 (предыдущий архив заменяется), запись продолжается в
// пустой файл. Строки по 8 байт при пороге 100 — по 12 строк на файл.
func TestRotatingFileRotatesBySize(t *testing.T) {
	path := filepath.Join(tempDir(t), "log", "vpn.log")
	rf, err := NewRotatingFile(path, 100)
	if err != nil {
		t.Fatalf("NewRotatingFile: %v", err)
	}

	all := logLines(0, 30)
	for i := 0; i < 30; i++ {
		line := fmt.Sprintf("line %02d\n", i)
		if _, err := rf.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if st.Size() > 100 {
			t.Fatalf("log size = %d after %d lines, exceeds limit 100", st.Size(), i+1)
		}
	}
	if err := rf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(all) != 240 {
		t.Fatalf("test fixture: %d bytes, want 240", len(all))
	}

	// 30 строк = 2 + 12 + 6: хранятся архив (строки 12–23) и текущий файл
	// (строки 24–29); более старая ротация (строки 0–11) заменена.
	backup, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("backup log after rotation: %v", err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("current log: %v", err)
	}
	if got := string(backup); got != logLines(12, 24) {
		t.Fatalf("backup log = %q, want %q", got, logLines(12, 24))
	}
	if got := string(current); got != logLines(24, 30) {
		t.Fatalf("current log = %q, want %q", got, logLines(24, 30))
	}
}

// TestRotatingFileRotatesOversizedExistingLog: файл, который на момент
// запуска уже больше порога (например, ротация была отключена), ротируется
// при первой же записи.
func TestRotatingFileRotatesOversizedExistingLog(t *testing.T) {
	path := filepath.Join(tempDir(t), "vpn.log")
	old := bytes.Repeat([]byte("x"), 150)
	if err := os.WriteFile(path, old, 0o644); err != nil {
		t.Fatalf("write old log: %v", err)
	}
	rf, err := NewRotatingFile(path, 100)
	if err != nil {
		t.Fatalf("NewRotatingFile: %v", err)
	}
	if _, err := rf.Write([]byte("new\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = rf.Close()

	backup, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("backup log: %v", err)
	}
	if !bytes.Equal(backup, old) {
		t.Fatalf("backup = %d bytes, want the previous 150-byte log", len(backup))
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("current log: %v", err)
	}
	if string(current) != "new\n" {
		t.Fatalf("current log = %q, want %q", current, "new\n")
	}
}

// TestRotatingFileEntryLargerThanLimit: запись больше порога не теряется и
// не рвётся — она попадает в файл целиком, а следующая запись ротирует
// файл (по одной такой записи на файл). Пустой файл не ротируется.
func TestRotatingFileEntryLargerThanLimit(t *testing.T) {
	path := filepath.Join(tempDir(t), "vpn.log")
	rf, err := NewRotatingFile(path, 10)
	if err != nil {
		t.Fatalf("NewRotatingFile: %v", err)
	}
	defer rf.Close()

	entry := bytes.Repeat([]byte("y"), 50)
	if _, err := rf.Write(entry); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Первая запись ушла в пустой файл без ротации: архива нет.
	if _, err := os.Stat(path + ".1"); err == nil {
		t.Fatal("unexpected rotation of an empty log")
	}

	for i := 0; i < 2; i++ {
		if n, err := rf.Write(entry); err != nil || n != len(entry) {
			t.Fatalf("Write = %d, %v, want %d, nil", n, err, len(entry))
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Size() != int64(len(entry)) {
		t.Fatalf("log size = %d, want %d (one complete entry)", st.Size(), len(entry))
	}
	backup, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("backup log: %v", err)
	}
	if !bytes.Equal(backup, entry) {
		t.Fatalf("backup = %d bytes, want the previous complete entry (%d bytes)", len(backup), len(entry))
	}
}

// TestRotatingFileDisabled: неположительный порог отключает ротацию.
func TestRotatingFileDisabled(t *testing.T) {
	path := filepath.Join(tempDir(t), "vpn.log")
	rf, err := NewRotatingFile(path, 0)
	if err != nil {
		t.Fatalf("NewRotatingFile: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := rf.Write(bytes.Repeat([]byte("z"), 50)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	_ = rf.Close()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Size() != 250 {
		t.Fatalf("log size = %d, want 250", st.Size())
	}
	if _, err := os.Stat(path + ".1"); err == nil {
		t.Fatal("unexpected rotation with rotation disabled")
	}
}

// TestRotatingFileConcurrentWrites: параллельные записи не рвутся и не
// перемешиваются внутри строки (slog пишет из разных горутин клиента).
// Хранятся только архив и текущий файл, поэтому сверяется целостность
// строк, а не полный объём записи.
func TestRotatingFileConcurrentWrites(t *testing.T) {
	path := filepath.Join(tempDir(t), "vpn.log")
	const limit = 1024
	rf, err := NewRotatingFile(path, limit)
	if err != nil {
		t.Fatalf("NewRotatingFile: %v", err)
	}

	const writers, perWriter = 8, 200
	lines := make([]string, writers)
	for w := range lines {
		lines[w] = fmt.Sprintf("writer %d line\n", w)
	}
	lineLen := len(lines[0])

	var wg sync.WaitGroup
	for _, line := range lines {
		wg.Add(1)
		go func(line string) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if n, err := rf.Write([]byte(line)); err != nil || n != len(line) {
					t.Errorf("Write = %d, %v", n, err)
					return
				}
			}
		}(line)
	}
	wg.Wait()

	// В хвосте лога могут остаться строки лишь нескольких писателей (те,
	// что дописали последними), поэтому контрольные строки от каждого
	// писателя дописываются подряд: все они обязаны сохраниться.
	for _, line := range lines {
		if _, err := rf.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	_ = rf.Close()

	seen := make(map[string]bool)
	for _, p := range []string{path + ".1", path} {
		data, err := os.ReadFile(p)
		if err != nil && p != path+".1" {
			t.Fatalf("read %s: %v", p, err)
		}
		if len(data) > limit {
			t.Fatalf("%s: size %d exceeds limit %d", p, len(data), limit)
		}
		if len(data)%lineLen != 0 {
			t.Fatalf("%s: size %d is not a multiple of line length %d (torn write)", p, len(data), lineLen)
		}
		for off := 0; off < len(data); off += lineLen {
			line := string(data[off : off+lineLen])
			if !slices.Contains(lines, line) {
				t.Fatalf("%s: interleaved or corrupted line %q", p, line)
			}
			seen[line] = true
		}
	}

	// Записано больше двух порогов — ротация была, и все контрольные
	// строки дошли до файлов.
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected a rotated backup log: %v", err)
	}
	if len(seen) != writers {
		t.Fatalf("logs keep lines of %d writers, want all %d", len(seen), writers)
	}
}
