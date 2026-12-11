package client

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
)

// Lazy — клиент с отложенной инициализацией: VPN-клиент (конфиг, TLS,
// параметры туннеля) создаётся при первой команде connect, а не при старте
// процесса.
//
// Так работает служба Windows: установщик кладёт в ProgramData только образцы
// конфига и сертификатов, а служба должна стартовать, отвечать по IPC и ждать,
// пока их заменят настоящими. Ошибка инициализации не завершает процесс —
// она возвращается команде connect и попадает в Status().LastError; следующая
// команда connect повторяет попытку. После успешной инициализации конфиг
// считается прочитанным: его замена вступает в силу после перезапуска
// процесса.
//
// init должен создавать клиент с Options.StartPaused: Run стартует из
// Connect и сразу переходит в режим ожидания, а ошибка создания TUN не
// завершает его (см. Run).
type Lazy struct {
	log  *slog.Logger
	ctx  context.Context
	init func(ctx context.Context) (*Client, error)

	mu      sync.Mutex
	c       *Client // nil, пока инициализация не удалась
	initErr error   // последняя ошибка инициализации (nil после успеха)
}

// NewLazy создаёт клиента с отложенной инициализацией. ctx — время жизни
// процесса (службы): его отмена останавливает Run созданного клиента.
func NewLazy(ctx context.Context, init func(ctx context.Context) (*Client, error), log *slog.Logger) *Lazy {
	if log == nil {
		log = slog.Default()
	}
	return &Lazy{log: log, ctx: ctx, init: init}
}

// Connect создаёт клиента, если он ещё не создан (первый вызов после старта
// или после ошибки инициализации), и снимает паузу — соединение
// устанавливается. Ошибка конфигурации возвращается вызывающему и
// сохраняется в Status.
func (l *Lazy) Connect() error {
	// Команды применяются под мьютексом: одновременные connect/disconnect
	// не могут переставиться (последняя команда пользователя побеждает).
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.c == nil {
		c, err := l.init(l.ctx)
		if err != nil {
			l.initErr = err
			l.log.Error("client init failed", "error", err)
			return err
		}
		l.c = c
		l.initErr = nil
		l.log.Info("client initialized")
		go l.run(c)
	}
	l.c.SetPaused(false)
	return nil
}

// Disconnect ставит паузу: соединение разрывается, переподключение
// останавливается до следующего Connect. До инициализации — no-op (клиент и
// так в режиме ожидания).
func (l *Lazy) Disconnect() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.c != nil {
		l.c.SetPaused(true)
	}
}

// Status возвращает состояние клиента. До инициализации клиент считается
// приостановленным; LastError содержит последнюю ошибку инициализации.
func (l *Lazy) Status() StatusSnapshot {
	l.mu.Lock()
	c, err := l.c, l.initErr
	l.mu.Unlock()

	if c != nil {
		return c.Status()
	}
	s := StatusSnapshot{Paused: true}
	if err != nil {
		s.LastError = err.Error()
	}
	return s
}

// run выполняет Run созданного клиента. Run останавливается только с
// отменой ctx (StartPaused), поэтому возврат до неё означает, что клиент
// неработоспособен (так бывает, если init создал его без StartPaused):
// клиент отбрасывается, чтобы следующая команда connect создала его заново.
func (l *Lazy) run(c *Client) {
	err := c.Run(l.ctx)
	if l.ctx.Err() != nil {
		return // процесс останавливается
	}

	l.mu.Lock()
	if l.c == c {
		l.c = nil
		l.initErr = fmt.Errorf("client stopped: %w", err)
	}
	l.mu.Unlock()
	l.log.Error("client Run exited before shutdown", "error", err)
}
