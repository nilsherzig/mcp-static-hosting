package main

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type requestKey struct{}

type requestInfo struct {
	log     *slog.Logger
	version int
}

func setVersion(r *http.Request, version int) {
	if info, ok := r.Context().Value(requestKey{}).(*requestInfo); ok {
		info.version = version
	}
}

func logger(ctx context.Context) *slog.Logger {
	if info, ok := ctx.Value(requestKey{}).(*requestInfo); ok {
		return info.log
	}
	return slog.Default()
}

func configureLogging(out io.Writer, format string) {
	var handler slog.Handler = slog.NewTextHandler(out, nil)
	if format == "json" {
		handler = slog.NewJSONHandler(out, nil)
	}
	slog.SetDefault(slog.New(handler))
}

type observedResponse struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *observedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *observedResponse) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *observedResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}
func (w *observedResponse) FlushError() error {
	if w.status == 0 {
		w.status = 200
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *observedResponse) Flush() { _ = w.FlushError() }

func logHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &requestInfo{log: slog.With("request_id", rand.Text())}
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, info))
		response := &observedResponse{ResponseWriter: w}
		next.ServeHTTP(response, r)
		if r.Pattern == "GET /-/health" && response.status == 204 {
			return
		}
		l := info.log
		if key, ok := requested(r); ok {
			l = l.With("path", key.Path)
			if info.version > 0 {
				l = l.With("version", info.version)
			} else if key.Version > 0 {
				l = l.With("version", key.Version)
			}
		}
		level := slog.LevelInfo
		if response.status >= 500 {
			level = slog.LevelError
		} else if response.status >= 400 {
			level = slog.LevelWarn
		}
		l.Log(r.Context(), level, "http request", "method", r.Method, "route", r.Pattern, "status", response.status, "bytes", response.bytes, "duration_ms", time.Since(start).Milliseconds())
	})
}

func logMCP(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		start := time.Now()
		result, err := next(ctx, method, req)
		l := logger(ctx)
		if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
			switch p.Name {
			case "artifact_upload_chunk", "artifact_save", "artifact_list", "artifact_get", "artifact_delete":
				l = l.With("tool", p.Name)
			default:
				l = l.With("tool", "unknown")
			}
		}
		call, _ := result.(*mcp.CallToolResult)
		success := err == nil && (call == nil || !call.IsError)
		l.Info("mcp request", "method", method, "success", success, "duration_ms", time.Since(start).Milliseconds())
		return result, err
	}
}
