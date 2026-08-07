package tunnel

import (
	"reflect"
	"testing"
)

// TestBlockIPv6Args проверяет сборку аргументов netsh для блокировки IPv6
// на всех платформах. Регрессия: fallback-ветка blockIPv6 заменяла "route"
// (args[3]) вместо подкоманды "add" (args[2]) — получалась несуществующая
// команда "netsh interface ipv6 add set ...".
func TestBlockIPv6Args(t *testing.T) {
	want := func(cmd string) []string {
		return []string{"interface", "ipv6", cmd, "route",
			"prefix=::/0", "interface=116", "metric=5"}
	}

	if got := blockIPv6Args(116, false); !reflect.DeepEqual(got, want("add")) {
		t.Fatalf("blockIPv6Args(116, add) = %v, want %v", got, want("add"))
	}
	if got := blockIPv6Args(116, true); !reflect.DeepEqual(got, want("set")) {
		t.Fatalf("blockIPv6Args(116, set) = %v, want %v", got, want("set"))
	}
}
