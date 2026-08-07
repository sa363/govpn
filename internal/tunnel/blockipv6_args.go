package tunnel

import "fmt"

// blockIPv6Args собирает аргументы команды netsh для блокировки IPv6:
//   - add:  netsh interface ipv6 add  route prefix=::/0 interface=N metric=5
//   - set:  netsh interface ipv6 set  route prefix=::/0 interface=N metric=5
//
// Вынесена в файл без build-тега, чтобы аргументы команды можно было
// проверять в тестах на любой платформе (см. blockipv6_args_test.go) —
// в т.ч. позицию подкоманды add/set: в структуре команды
// "interface ipv6 <add|set> route" подкоманда стоит на индексе 2,
// из-за ошибки индекса (args[3] вместо args[2]) netsh получал
// несуществующую команду "interface ipv6 add set ...".
func blockIPv6Args(idx int, replace bool) []string {
	cmd := "add"
	if replace {
		cmd = "set"
	}
	return []string{"interface", "ipv6", cmd, "route",
		"prefix=::/0", fmt.Sprintf("interface=%d", idx), "metric=5"}
}
