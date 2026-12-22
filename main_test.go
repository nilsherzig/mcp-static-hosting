package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T, file string) *store {
	t.Helper()
	s, err := openStore(file, "https://static.example")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	return s
}

func TestWorkflow(t *testing.T) {
	file := filepath.Join(t.TempDir(), "files.db")
	s := testStore(t, file)
	h := s.routes("secret")
	request := func(method, path, body, token string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://static.example"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w
	}
	call := func(tool, args string) string {
		t.Helper()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artifact_%s","arguments":%s}}`, tool, args)
		w := request("POST", "/mcp", body, "secret", 200)
		var res struct {
			Result struct{ StructuredContent json.RawMessage }
		}
		if json.Unmarshal(w.Body.Bytes(), &res) != nil || len(res.Result.StructuredContent) == 0 {
			t.Fatal(w.Body.String())
		}
		return string(res.Result.StructuredContent)
	}
	request("POST", "/mcp", "", "bad", 401)
	call("save", `{"path":"guide","name":"<b>Guide</b>","expected_version":0,"content":"one"}`)
	call("save", `{"path":"guide","expected_version":1,"content":"two"}`)
	call("save", `{"path":"guide","expected_version":2,"new_path":"vpn"}`)
	s.db.Close()
	h = testStore(t, file).routes("secret")
	for _, suffix := range []string{"", "/v/1"} {
		if loc := request("GET", "/guide"+suffix, "", "", 307).Header().Get("Location"); loc != "/vpn"+suffix {
			t.Fatal(loc)
		}
	}
	page := request("GET", "/vpn/v/1", "", "", 200).Body.String()
	for _, want := range []string{"&lt;b&gt;Guide&lt;/b&gt;", `sandbox="allow-scripts"`, `src="/vpn/v/1/raw"`, `href="/vpn/v/3"`} {
		if !strings.Contains(page, want) {
			t.Error(want)
		}
	}
	raw := request("GET", "/guide/v/1/raw", "", "", 200)
	if raw.Body.String() != "one" || !strings.Contains(raw.Header().Get("Content-Security-Policy"), "sandbox allow-scripts") {
		t.Fatal(raw)
	}
	request("GET", "/vpn/v/4", "", "", 404)
	if got := call("get", `{"path":"vpn"}`); !strings.Contains(got, `"content":"two"`) {
		t.Fatal(got)
	}
	call("save", `{"path":"vpn","expected_version":3,"restore_version":1}`)
	if got := call("get", `{"path":"vpn"}`); !strings.Contains(got, `"content":"one"`) || !strings.Contains(got, `"version":4`) {
		t.Fatal(got)
	}
	if got := call("list", `{"path":"guide"}`); strings.Count(got, `"version":`) != 4 {
		t.Fatal(got)
	}
	if got := call("list", `{}`); strings.Count(got, `"version":`) != 1 {
		t.Fatal(got)
	}
	call("save", `{"path":"blob","expected_version":0,"media_type":"application/octet-stream","encoding":"base64","content":"/wA="}`)
	if got := call("get", `{"path":"blob"}`); !strings.Contains(got, `"content":"/wA="`) {
		t.Fatal(got)
	}
}

func TestConflicts(t *testing.T) {
	s := testStore(t, ":memory:")
	ctx := t.Context()
	empty := ""
	for _, path := range []string{"a", "b"} {
		if _, err := s.save(ctx, change{Path: path, Content: &empty}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []change{
		{Path: "a", Content: &empty}, {Path: "a", Expected: 1, NewPath: "b"}, {Path: "mcp", Content: &empty}, {Path: "../x", Content: &empty}, {Path: "a", Expected: 1, Restore: 2}, {Path: "large", Content: new(strings.Repeat("x", maxSize+1))},
	} {
		if _, err := s.save(ctx, c); err == nil {
			t.Errorf("accepted %s", c.Path)
		}
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.save(ctx, change{Path: "a", Expected: 1, NewPath: "c"})
			results <- err
		}()
	}
	if (<-results == nil) == (<-results == nil) {
		t.Fatal("expected exactly one successful write")
	}
	if _, err := s.save(ctx, change{Path: "b", Expected: 1, NewPath: "a"}); err == nil {
		t.Fatal("reused alias")
	}
}

type streamRecorder struct {
	*httptest.ResponseRecorder
	messages chan string
}

func (w *streamRecorder) Flush() {
	w.messages <- w.Body.String()
	w.Body.Reset()
}

func TestLiveUpdates(t *testing.T) {
	s := testStore(t, ":memory:")
	h := s.routes("secret")
	save := func(n int) {
		t.Helper()
		if _, err := s.save(t.Context(), change{Path: "demo", Expected: n, Content: new("demo")}); err != nil {
			t.Fatal(err)
		}
	}
	save(0)
	for path, live := range map[string]bool{"/demo": true, "/demo/v/1": false} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if strings.Contains(w.Body.String(), "new EventSource") != live {
			t.Fatal(path)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &streamRecorder{httptest.NewRecorder(), make(chan string, 2)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/demo/events", nil))
	}()
	for i := 1; i <= 2; i++ {
		select {
		case msg := <-w.messages:
			if msg != fmt.Sprintf("data: %d\n\n", i) {
				t.Fatal(msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing event")
		}
		if i == 1 {
			save(1)
		}
	}
	cancel()
	<-done
}
