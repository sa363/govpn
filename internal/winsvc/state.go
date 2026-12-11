//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Installed сообщает, зарегистрирована ли служба Name в системе.
func Installed() (bool, error) {
	h, err := openService()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	_ = windows.CloseServiceHandle(h)
	return true, nil
}

// State возвращает текущее состояние службы Name. Если служба не
// зарегистрирована, ошибка обёртывает windows.ERROR_SERVICE_DOES_NOT_EXIST.
func State() (svc.State, error) {
	h, err := openService()
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(h)

	var st windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err = windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &needed)
	if err != nil {
		return 0, fmt.Errorf("winsvc: query service %s: %w", Name, err)
	}
	return svc.State(st.CurrentState), nil
}

// openService открывает службу Name с правом SERVICE_QUERY_STATUS.
//
// Вместо svc/mgr открывается напрямую: mgr.Connect и mgr.OpenService
// запрашивают полный доступ (SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS),
// который есть только у администратора. Эти функции вызывает vpn-tray
// обычного пользователя — ему хватает права подключиться к SCM и запросить
// состояние службы.
func openService() (windows.Handle, error) {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, fmt.Errorf("winsvc: connect to service control manager: %w", err)
	}
	defer windows.CloseServiceHandle(mgr)

	name, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenService(mgr, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return 0, err // без обёртки: Installed различает это по errors.Is
		}
		return 0, fmt.Errorf("winsvc: open service %s: %w", Name, err)
	}
	return h, nil
}
