//go:build windows
// +build windows

package tunnel

// Тесты парсера netsh-маршрутов (parseDefaultRoute) вынесены в
// route_parse_test.go — без build-тега, чтобы исполняться на Linux CI
// (см. make check). Здесь — только Windows-специфичные тесты.
