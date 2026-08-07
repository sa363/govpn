package ipc

import (
	"bufio"
	"io"
	"sync"
)

// lineReader — построчное чтение из net.Conn с лимитом длины строки.
type lineReader struct {
	r   *bufio.Reader
	max int
}

// newLineReader создаёт построчный читатель поверх conn.
func newLineReader(r io.Reader) *lineReader {
	return &lineReader{r: bufio.NewReader(r), max: maxMessageSize}
}

// readLine возвращает следующую строку без завершающего \n.
// Возвращает io.EOF при закрытии канала до данных.
func (l *lineReader) readLine() ([]byte, error) {
	line, err := l.r.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	// ReadBytes может вернуть данные вместе с io.EOF — без \n их игнорируем,
	// т.к. кадр обязан завершаться переводом строки.
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return nil, io.ErrUnexpectedEOF
	}
	if len(line)-1 > l.max {
		return nil, io.ErrUnexpectedEOF
	}
	return line[:len(line)-1], nil
}

// idGen — потокобезопасный генератор идентификаторов запросов.
type idGen struct {
	mu sync.Mutex
	n  int64
}

// next возвращает следующий идентификатор.
func (g *idGen) next() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return g.n
}
