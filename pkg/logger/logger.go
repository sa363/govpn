package logger

import (
	"io"
	"os"

	"log/slog"
)

// Level maps string log levels to slog.Level values.
var levelMap = map[string]slog.Level{
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

// New creates a new structured logger based on the given level and format.
// levelStr is one of "debug", "info", "warn", "error".
// formatStr is one of "text" or "json".
// output is an io.Writer (defaults to os.Stderr if empty).
func New(levelStr, formatStr string, output io.Writer) *slog.Logger {
	level := slog.LevelInfo
	if l, ok := levelMap[levelStr]; ok {
		level = l
	}

	if output == nil {
		output = os.Stderr
	}

	var handler slog.Handler
	switch formatStr {
	case "json":
		handler = slog.NewJSONHandler(output, &slog.HandlerOptions{Level: level})
	default:
		handler = slog.NewTextHandler(output, &slog.HandlerOptions{Level: level})
	}

	return slog.New(handler)
}

// MustNew creates a new logger and panics on failure (for use in init).
func MustNew(levelStr, formatStr string, output io.Writer) *slog.Logger {
	return New(levelStr, formatStr, output)
}
