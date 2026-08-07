package ipc

import (
	"log/slog"
	"net"
	"sync"
)

// Handler обрабатывает команды, поступающие от tray.
type Handler interface {
	// Handle выполняет команду и возвращает ответ с тем же ID.
	Handle(req Request) Response
}

// HandlerFunc — функциональная реализация Handler.
type HandlerFunc func(req Request) Response

// Handle вызывает функцию-обработчик.
func (f HandlerFunc) Handle(req Request) Response { return f(req) }

// maxConcurrent — лимит одновременных клиентских соединений
// (tray + возможный повторный dial после рестарта).
const maxConcurrent = 4

// Server — IPC-сервер поверх net.Listener (named pipe / unix socket).
// Принимает соединения, читает запросы JSON-lines и отвечает.
type Server struct {
	ln        net.Listener
	h         Handler
	log       *slog.Logger
	wg        sync.WaitGroup // accept-loop (и всё, что блокирует Close)
	closed    chan struct{}
	closeOnce sync.Once
	slots     chan struct{}

	// connsMu сериализует регистрацию/удаление соединений и проверку
	// закрытия в acceptLoop. connsWg считает обслуживаемые соединения:
	// Add выполняется под connsMu вместе с регистрацией, поэтому после
	// Close (который проходит под тем же мутексом) новые Add невозможны.
	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
	connsWg sync.WaitGroup
}

// NewServer создаёт IPC-сервер на заданном listener'е.
func NewServer(ln net.Listener, h Handler, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		ln:     ln,
		h:      h,
		log:    log,
		closed: make(chan struct{}),
		slots:  make(chan struct{}, maxConcurrent),
		conns:  make(map[net.Conn]struct{}),
	}
}

// Start запускает accept-loop в фоновой горутине. Не блокируется.
func (s *Server) Start() {
	s.wg.Add(1)
	go s.acceptLoop()
}

// Close останавливает сервер: закрывает listener и активные соединения,
// затем ждёт завершения accept-loop и обработчиков. Безопасно вызывать
// несколько раз.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()

		// Закрываем активные соединения, чтобы разблокировать чтение
		// в serveConn (иначе connsWg.Wait() зависнет навсегда).
		s.connsMu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.connsMu.Unlock()

		// После прохода под connsMu новых Add в connsWg быть не может:
		// acceptLoop регистрирует соединение только под тем же мутексом
		// и после закрытия s.closed больше не принимает.
		s.connsWg.Wait()
	})
	s.wg.Wait()
}

// acceptLoop принимает соединения до закрытия сервера.
func (s *Server) acceptLoop() {
	defer s.wg.Done()

	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				s.log.Warn("ipc accept failed", "error", err)
				continue
			}
		}

		// Ограничиваем число одновременных клиентов: превысившие лимит
		// соединения закрываются сразу (tray должен повторять dial).
		select {
		case s.slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		// Регистрация под мутексом: если сервер уже закрывается, новый
		// клиент не принимается; иначе соединение попадёт в Close.
		s.connsMu.Lock()
		select {
		case <-s.closed:
			s.connsMu.Unlock()
			<-s.slots
			_ = conn.Close()
			return
		default:
		}
		s.conns[conn] = struct{}{}
		s.connsWg.Add(1)
		s.connsMu.Unlock()

		go s.serveConn(conn)
	}
}

// serveConn обслуживает одно клиентское соединение.
func (s *Server) serveConn(conn net.Conn) {
	defer s.connsWg.Done()
	defer func() { <-s.slots }()
	defer conn.Close()
	defer func() {
		s.connsMu.Lock()
		delete(s.conns, conn)
		s.connsMu.Unlock()
	}()

	r := newLineReader(conn)

	for {
		var req Request
		if err := readMessage(r, &req); err != nil {
			return // клиент закрыл канал или прислал мусор
		}

		resp := s.h.Handle(req)
		// Ответ всегда с ID запроса: клиент сопоставляет по ID.
		resp.ID = req.ID
		if err := writeMessage(conn, resp); err != nil {
			return
		}
	}
}
