// Package logx logs logfmt lines to stdout without the time, which journald
// adds. It leaves slog's default logger alone, since Caddy takes it over.
package logx

import (
	"log/slog"
	"os"
	"strings"
)

var (
	level = new(slog.LevelVar)
	l     = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch {
			case a.Key == slog.TimeKey:
				return slog.Attr{}
			case a.Key == slog.LevelKey && a.Value.Any() == slog.LevelWarn:
				return slog.String("level", "warning")
			case a.Key == slog.LevelKey:
				return slog.String("level", strings.ToLower(a.Value.String()))
			}
			return a
		},
	}))
)

func SetDebug(on bool) {
	if on {
		level.Set(slog.LevelDebug)
	} else {
		level.Set(slog.LevelInfo)
	}
}

func IsDebug() bool { return level.Level() == slog.LevelDebug }

func Debug(msg string, kv ...any) { l.Debug(msg, kv...) }
func Info(msg string, kv ...any)  { l.Info(msg, kv...) }
func Warn(msg string, kv ...any)  { l.Warn(msg, kv...) }
func Error(msg string, kv ...any) { l.Error(msg, kv...) }
