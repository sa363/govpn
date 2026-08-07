package main

import "testing"

func TestValidClientID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want bool
	}{
		{"простой идентификатор", "alice", true},
		{"цифры и дефис", "client-007", true},
		{"подчёркивание и точка", "user.name_2", true},
		{"пустая строка", "", false},
		{"разделитель пути", "a/b", false},
		{"обратный слеш", `a\b`, false},
		{"обход каталога", "..", false},
		{"обход каталога с префиксом", "alice/../../etc", false},
		{"пробел", "alice smith", false},
		{"управляющий символ", "a\nb", false},
		{"кириллица", "алиса", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validClientID(tt.id); got != tt.want {
				t.Errorf("validClientID(%q) = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}
