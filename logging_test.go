package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONLogs(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	var logs bytes.Buffer
	configureLogging(&logs, "json")
	h := logHTTP(testStore(t, ":memory:").routes("secret-token"))
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artifact_save","arguments":{"path":"sample","expected_version":0,"content":"secret-content"}}}`
	r := httptest.NewRequest("POST", "https://static.example/mcp?code=secret-code", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret-token")
	r.Header.Set("Cookie", "test=secret-cookie")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), r)
	text := logs.String()
	if strings.Contains(text, "secret-") {
		t.Fatal("sensitive data in logs")
	}
	for _, want := range []string{`"tool":"artifact_save"`, `"msg":"artifact saved"`, `"status":200`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
	var id string
	for line := range strings.Lines(text) {
		var event struct {
			ID string `json:"request_id"`
		}
		if json.Unmarshal([]byte(line), &event) != nil || event.ID == "" || id != "" && event.ID != id {
			t.Fatal("invalid JSON or request ID")
		}
		id = event.ID
	}
}
