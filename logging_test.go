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
	for _, want := range []string{`"client":"shared-token"`, `"tool":"artifact_save"`, `"msg":"artifact saved"`, `"status":200`} {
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

func TestArtifactRequestLogs(t *testing.T) {
	s := testStore(t, ":memory:")
	s.oauth = true
	if _, err := s.db.Exec(oauthSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO oauth_sessions VALUES('session',?,?,unixepoch()+60,?,unixepoch()+120)", "https://chatgpt.com/oauth/client.json", digest("private-access"), digest("private-refresh")); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := s.save(t.Context(), change{Path: "doc", Content: new("private-body"), Expected: i}); err != nil {
			t.Fatal(err)
		}
	}
	old := slog.Default()
	defer slog.SetDefault(old)
	var logs bytes.Buffer
	configureLogging(&logs, "json")
	h := logHTTP(s.routes("token"))
	for path, version := range map[string]int{"/doc": 2, "/doc/v/1": 1, "/doc/v/1/raw": 1} {
		logs.Reset()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path+"?private-query", nil))
		var row struct {
			Path    string
			Version int
		}
		if json.Unmarshal(logs.Bytes(), &row) != nil || row.Path != "doc" || row.Version != version || strings.Contains(logs.String(), "private-") {
			t.Fatal("incorrect request metadata", path)
		}
	}
	logs.Reset()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artifact_get","arguments":{"path":"doc"}}}`))
	r.Header.Set("Authorization", "Bearer private-access")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if strings.Contains(logs.String(), "private-") {
		t.Fatal("logged credentials or content")
	}
	for _, key := range []string{`"client":"ChatGPT"`, `"version":2`, `"path":"doc"`, `"tool":"artifact_get"`} {
		if !strings.Contains(logs.String(), key) {
			t.Fatal("missing", key)
		}
	}
}
