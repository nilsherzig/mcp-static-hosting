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
	var staged progress
	if err := json.Unmarshal([]byte(call("upload_chunk", `{"total_bytes":6,"offset":0,"content":"YWJj"}`)), &staged); err != nil || staged.ID == "" || staged.Next != 3 {
		t.Fatal(staged, err)
	}
	request("GET", "/chunks", "", "", 404)
	call("upload_chunk", fmt.Sprintf(`{"total_bytes":6,"offset":3,"content":"ZGVm","upload_id":%q}`, staged.ID))
	call("save", fmt.Sprintf(`{"path":"chunks","expected_version":0,"upload_id":%q}`, staged.ID))
	if got := call("get", `{"path":"chunks","chunk_number":1}`); !strings.Contains(got, `"content":"YWJjZGVm"`) || !strings.Contains(got, `"size_bytes":6`) {
		t.Fatal(got)
	}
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
	if got := call("list", `{}`); strings.Count(got, `"version":`) != 2 {
		t.Fatal(got)
	}
	marker := call("delete", `{"path":"vpn","expected_version":4}`)
	if !strings.Contains(marker, `"deleted":true`) || !strings.Contains(marker, `"version":5`) {
		t.Fatal(marker)
	}
	for _, path := range []string{"/vpn", "/guide"} {
		for _, suffix := range []string{"", "/events", "/v/1", "/v/1/raw", "/v/4/raw", "/v/5", "/v/5/raw"} {
			request("GET", path+suffix, "", "", 404)
		}
	}
	if got := call("get", `{"path":"vpn","version":2}`); !strings.Contains(got, `"content":"two"`) {
		t.Fatal(got)
	}
	call("save", `{"path":"vpn","expected_version":5,"restore_version":2}`)
	if got := request("GET", "/vpn/v/6/raw", "", "", 200).Body.String(); got != "two" {
		t.Fatal(got)
	}
	request("GET", "/guide/v/1/raw", "", "", 200)
	request("GET", "/vpn/v/5/raw", "", "", 404)
	request("GET", "/vpn/v/5", "", "", 404)
	if strings.Contains(request("GET", "/vpn", "", "", 200).Body.String(), "/v/5") {
		t.Fatal("deletion marker linked")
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

func TestOfflineMigration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "existing.db")
	s := testStore(t, file)
	ctx := t.Context()
	if _, err := s.save(ctx, change{Path: "demo", Content: new("first")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("ALTER TABLE revisions DROP COLUMN deleted"); err != nil {
		t.Fatal(err)
	}
	s.db.Close()
	s = testStore(t, file)
	if _, err := s.save(ctx, change{Path: "demo", Expected: 0, remove: true}); err == nil {
		t.Fatal("stale delete")
	}
	if _, err := s.save(ctx, change{Path: "demo", Expected: 1, remove: true}); err != nil {
		t.Fatal(err)
	}
	s.db.Close()
	s = testStore(t, file)
	for _, c := range []change{
		{Path: "demo", Expected: 2, remove: true},
		{Path: "demo", Expected: 2, Content: new("replace")},
		{Path: "demo", Expected: 2, NewPath: "other"},
		{Path: "demo", Expected: 2, Restore: 2},
		{Path: "demo", Expected: 1, Restore: 1},
	} {
		if _, err := s.save(ctx, c); err == nil {
			t.Fatal("invalid save on offline artifact")
		}
	}
	if _, err := s.save(ctx, change{Path: "demo", Expected: 2, Restore: 1}); err != nil {
		t.Fatal(err)
	}
	_, r, b, err := s.read(ctx, s.db, lookup{Path: "demo"})
	if err != nil || r.Deleted || r.Version != 3 || string(b) != "first" {
		t.Fatal("restore after restart failed")
	}
}

func TestEmbeddedVersionLink(t *testing.T) {
	s := testStore(t, ":memory:")
	html := `<a href="/demo/v/1">Version 1</a>`
	if _, err := s.save(t.Context(), change{Path: "demo", Content: &html}); err != nil {
		t.Fatal(err)
	}
	h := s.routes("local")
	for _, dest := range []string{"iframe", "document", ""} {
		req := httptest.NewRequest("GET", "/demo/v/1", nil)
		req.Header.Set("Sec-Fetch-Dest", dest)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		body := w.Body.String()
		embedded := dest == "iframe"
		if !strings.Contains(body, `name="color-scheme" content="light dark"`) || !strings.Contains(body, "prefers-color-scheme:dark") {
			t.Fatalf("missing early theme for %q", dest)
		}
		if !embedded && strings.Index(body, "classList.add('pending')") < 0 {
			t.Fatal("missing frame loading guard")
		}
		if w.Code != 200 || strings.Contains(body, "parent.postMessage") != embedded || strings.Contains(body, "<iframe") == embedded {
			t.Fatalf("bad response for %q", dest)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") && !embedded {
			t.Fatal("the full viewer must not be embedded")
		}
	}
	req := httptest.NewRequest("GET", "/demo/v/1/raw", nil)
	req.Header.Set("Sec-Fetch-Dest", "iframe")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Body.String() != html {
		t.Fatal("changed the original file")
	}
}

func TestViewerInstructions(t *testing.T) {
	h := testStore(t, ":memory:").routes("token")
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer token")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !strings.Contains(w.Body.String(), historyInstructions) {
			t.Fatal(w.Body.String())
		}
	}
}

func TestIndexAndIndependentAsset(t *testing.T) {
	s := testStore(t, ":memory:")
	h := s.routes("secret")
	get := func(path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w
	}
	if !strings.Contains(get("/", 200).Body.String(), "No artifacts yet") {
		t.Fatal("empty index")
	}
	get("/unknown/path", 404)
	save := func(c change) revision {
		t.Helper()
		rev, err := s.save(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	asset := save(change{Path: "logo.png", Content: new("iVBORw0KGgo="), Encoding: "base64", MediaType: "image/png"})
	tag := "<img src=\"" + asset.RawURL + "\">"
	save(change{Path: "draft", Name: "<b>Guide</b>", Content: &tag})
	save(change{Path: "draft", NewPath: "guide", Expected: 1, Content: new("edited " + tag)})
	for _, path := range []string{"/guide/v/1/raw", "/guide/v/2/raw"} {
		if !strings.Contains(get(path, 200).Body.String(), tag) {
			t.Error(path)
		}
	}
	raw := get("/logo.png/v/1/raw", 200)
	if raw.Body.String() != "\x89PNG\r\n\x1a\n" || raw.Header().Get("Content-Type") != "image/png" || raw.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("incorrect asset response")
	}
	if history, err := s.list(t.Context(), asset.Path); err != nil || len(history) != 1 {
		t.Fatal("asset changed", err)
	}
	// Force timestamps whose textual order disagrees with chronology.
	if _, err := s.db.Exec("UPDATE revisions SET updated=CASE WHEN path='guide' THEN '2026-01-01T00:00:00.1Z' ELSE '2026-01-01T00:00:00Z' END"); err != nil {
		t.Fatal(err)
	}
	w := get("/", 200)
	body := w.Body.String()
	guide, logo := strings.Index(body, `href="/guide"`), strings.Index(body, `href="/logo.png"`)
	if guide < 0 || logo <= guide || strings.Count(body, "<li>") != 2 || strings.Contains(body, "draft") || !strings.Contains(body, "&lt;b&gt;Guide&lt;/b&gt;") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(body)
	}
	save(change{Path: asset.Path, Expected: 1, remove: true})
	get("/logo.png/v/1/raw", 404)
	if strings.Contains(get("/", 200).Body.String(), asset.Path) {
		t.Fatal("offline asset exposed")
	}
}

func TestChunkValidation(t *testing.T) {
	s := testStore(t, ":memory:")
	u := &s.uploads
	p, err := u.appendChunk(chunk{Total: 2, Content: "YQ=="})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []chunk{
		{Total: maxSize + 1, Content: "YQ=="},
		{Total: 2, Content: "bad"},
		{Total: 2, ID: p.ID, Content: "YQ=="},
		{Total: 2, ID: p.ID, Offset: 1, Content: "YWE="},
		{Total: 3, ID: p.ID, Offset: 1, Content: "YQ=="},
	} {
		if _, err := u.appendChunk(c); err == nil {
			t.Fatal("accepted invalid chunk")
		}
	}
	c := change{Path: "file", UploadID: p.ID}
	if _, err := s.save(t.Context(), c); err == nil {
		t.Fatal("published incomplete file")
	}
	if _, err := u.appendChunk(chunk{Total: 2, ID: p.ID, Offset: 1, Content: "Yg=="}); err != nil {
		t.Fatal(err)
	}
	c.Content = new("invalid")
	if _, err := s.save(t.Context(), c); err == nil {
		t.Fatal("accepted ambiguous content")
	}
	c.Content = nil
	if _, err := s.save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := u.complete(p.ID); err == nil || u.reserved != 0 {
		t.Fatal("upload ID still active")
	}
}
