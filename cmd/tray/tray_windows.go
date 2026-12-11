//go:build windows

package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/getlantern/systray"
	"golang.org/x/sys/windows/svc"

	"vpn/internal/ipc"
	"vpn/internal/winsvc"
)

// Иконки состояний. Windows требует именно .ico (LoadImageW), PNG не
// работает; файлы сгенерированы (16x16, 32bpp) в cmd/tray/assets/.
//
//go:embed assets/connected.ico
var iconConnected []byte

//go:embed assets/disconnected.ico
var iconDisconnected []byte

//go:embed assets/connecting.ico
var iconConnecting []byte

// pollInterval — период опроса демона.
const pollInterval = 1500 * time.Millisecond

// daemonWaitTimeout — сколько ждать появления IPC-канала после запуска демона.
const daemonWaitTimeout = 10 * time.Second

var (
	ipcPath string
	logPath string

	mStatus *systray.MenuItem
	mToggle *systray.MenuItem
	mExit   *systray.MenuItem

	daemon *exec.Cmd // демон, запущенный этим процессом (nil — если не мы)

	// serviceMode — демон это служба Windows (winsvc.Name): её запускает и
	// останавливает SCM, tray только шлёт команды по IPC. false — портативный
	// режим: tray сам запускает vpn-client.exe -ipc рядом с собой.
	serviceMode bool
)

// main — точка входа tray-процесса. systray.Run блокирует до Quit,
// вся работа выполняется в горутинах, стартующих из onReady.
func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "", "path to client config (default: VPN_CONFIG or configs/client.yaml)")
	flag.StringVar(&ipcPath, "pipe", "", "override IPC pipe path (default: user pipe)")
	flag.Parse()

	if ipcPath == "" {
		p, err := ipc.DefaultSocketPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve ipc path: %v\n", err)
			os.Exit(1)
		}
		ipcPath = p
	}

	// Состояние службы SCM отдаёт и без прав администратора. Если запросить
	// его не удалось, работаем как в портативном режиме.
	if installed, err := winsvc.Installed(); err != nil {
		fmt.Fprintf(os.Stderr, "query service %s: %v\n", winsvc.Name, err)
	} else {
		serviceMode = installed
	}

	if logPath == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			logPath = filepath.Join(dir, "vpn", "vpn-tray.log")
		}
	}

	systray.Run(onReady, onExit)
}

// onReady выполняется в отдельной горутине после инициализации трея.
func onReady() {
	mStatus = systray.AddMenuItem("Status: Disconnected", "VPN client state")
	mToggle = systray.AddMenuItem("Connect", "Establish VPN connection")
	mExit = systray.AddMenuItem("Exit", "Stop the VPN client and quit tray")
	if serviceMode {
		// Службу останавливает только SCM (с правами администратора): выход
		// из tray её не трогает.
		mExit.SetTooltip("Quit tray; the service and the connection keep running")
	}

	systray.SetTooltip("VPN client")
	systray.SetIcon(iconDisconnected)

	// Демон: если IPC-канал ещё недоступен, в портативном режиме запускаем
	// vpn-client -ipc и ждём появления канала (пользователь может запустить
	// демон сам); со службой просто ждём, пока она поднимется.
	go ensureDaemon()

	// Клики меню. ClickedCh небуферизован: читаем немедленно.
	go func() {
		for range mToggle.ClickedCh {
			st, err := queryStatus(ipcPath)
			if err != nil {
				continue
			}
			cmd := ipc.CmdConnect
			if st.Connected {
				cmd = ipc.CmdDisconnect
			}
			if st, err := sendCmd(ipcPath, cmd); err == nil {
				applyStatus(st)
			}
		}
	}()

	go func() {
		for range mExit.ClickedCh {
			// Портативный режим — корректное завершение демона (ответ успеет
			// вернуться: shutdown в демоне откладывается на 100 мс), даже если
			// демон запущен вручную, а не нами. Службу останавливает только
			// SCM: выход из tray оставляет её и соединение как есть.
			if !serviceMode {
				_, _ = sendCmd(ipcPath, ipc.CmdShutdown)
			}
			systray.Quit()
		}
	}()

	go pollLoop()
}

// pollLoop периодически опрашивает демон и обновляет меню/иконку.
func pollLoop() {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for range ticker.C {
		st, err := queryStatus(ipcPath)
		if err != nil {
			applyStatus(nil) // демон недоступен
			continue
		}
		applyStatus(st)
	}
}

// applyStatus обновляет меню, тултип и иконку по состоянию демона.
// nil означает, что демон недоступен по IPC.
func applyStatus(st *ipc.Status) {
	if st == nil {
		title, hint := offlineStatus()
		mStatus.SetTitle(title)
		mStatus.SetTooltip(hint)
		systray.SetTooltip("VPN client — " + hint)
		systray.SetIcon(iconDisconnected)
		mToggle.SetTitle("Connect")
		mToggle.Disable()
		return
	}

	mToggle.Enable()

	switch {
	case st.Connected:
		mStatus.SetTitle("Status: Connected")
		mStatus.SetTooltip(fmt.Sprintf("Connected via %s since %s", st.Transport, st.Since))
		systray.SetTooltip(fmt.Sprintf("VPN client — connected (%s)", st.Transport))
		systray.SetIcon(iconConnected)
		mToggle.SetTitle("Disconnect")

	case st.Paused:
		mStatus.SetTitle("Status: Disconnected")
		if st.LastError != "" {
			mStatus.SetTooltip(st.LastError)
		} else {
			mStatus.SetTooltip("VPN connection paused")
		}
		systray.SetTooltip("VPN client — disconnected")
		systray.SetIcon(iconDisconnected)
		mToggle.SetTitle("Connect")

	default: // соединение устанавливается / демон жив, но нет связи
		mStatus.SetTitle("Status: Connecting…")
		if st.LastError != "" {
			mStatus.SetTooltip(st.LastError)
		} else {
			mStatus.SetTooltip("Establishing tunnel")
		}
		systray.SetTooltip("VPN client — connecting")
		systray.SetIcon(iconConnecting)
		mToggle.SetTitle("Disconnect")
	}
}

// offlineStatus описывает для меню состояние, когда демон не отвечает по
// IPC. Со службой это не обязательно авария: она может ещё запускаться или
// быть остановлена администратором — тогда tray показывает её состояние
// по SCM (запрос состояния не требует прав администратора).
func offlineStatus() (title, hint string) {
	if !serviceMode {
		return "Status: Daemon offline", "vpn-client is not running"
	}
	state, err := winsvc.State()
	if err != nil {
		return "Status: Service unavailable", "Cannot query service " + winsvc.Name + ": " + err.Error()
	}
	switch state {
	case svc.StartPending:
		return "Status: Service starting…", "Service " + winsvc.Name + " is starting"
	case svc.StopPending:
		return "Status: Service stopping…", "Service " + winsvc.Name + " is stopping"
	case svc.Running:
		return "Status: Service not responding", "Service " + winsvc.Name + " is running, but the control channel is unavailable"
	default:
		return "Status: Service stopped", "Start the service as administrator: sc start " + winsvc.Name + " (or reboot)"
	}
}

// onExit выполняется на потоке событий перед завершением процесса.
// Демон к этому моменту уже получил shutdown (см. обработчик Exit);
// здесь только закрываем handle, если демон был запущен нами.
func onExit() {
	if daemon != nil {
		_ = daemon.Process.Release()
	}
}

// ensureDaemon добивается доступа к демону по IPC. В портативном режиме
// запускает его, если канал недоступен; со службой ничего не запускает —
// только даёт ей время подняться (она может ещё стартовать после входа
// пользователя). Дальше состояние отслеживает pollLoop.
func ensureDaemon() {
	// Даём уже запущенному демону (или остаткам предыдущего tray) шанс
	// ответить.
	wait := daemonWaitTimeout
	for {
		if _, err := queryStatus(ipcPath); err == nil {
			return // демон уже работает (запущен нами ранее или вручную)
		}
		if wait <= 0 || serviceMode {
			return // не дождались: tray остаётся "offline", пока канал не появится
		}

		// Запускаем демон один раз.
		if daemon == nil {
			cmd, err := startDaemon()
			if err != nil {
				applyStatus(nil)
				return
			}
			daemon = cmd
		}

		time.Sleep(300 * time.Millisecond)
		wait -= 300 * time.Millisecond
	}
}

// startDaemon запускает vpn-client -ipc, ища бинарник рядом с tray.
// Логи демона пишутся в каталог кеша пользователя.
func startDaemon() (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	bin := filepath.Join(filepath.Dir(exe), "vpn-client.exe")
	if _, err := os.Stat(bin); err != nil {
		// fallback: бинарник в PATH (например, при запуске из исходников)
		if p, perr := exec.LookPath("vpn-client"); perr == nil {
			bin = p
		} else {
			return nil, fmt.Errorf("vpn-client.exe not found next to tray: %w", err)
		}
	}

	args := []string{"-ipc"}
	if cfg := flag.Lookup("config"); cfg != nil && cfg.Value.String() != "" {
		args = append(args, "-config", cfg.Value.String())
	}

	cmd := exec.Command(bin, args...)

	if logPath != "" {
		// Каталог кеша может не существовать (первый запуск): без этого
		// файл не открывался, и логи демона молча терялись.
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err == nil {
			f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				cmd.Stdout = f
				cmd.Stderr = f
			}
		}
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start daemon: %w", err)
	}
	return cmd, nil
}
