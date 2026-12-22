package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestOAuth(t *testing.T) {
	s := testStore(t, ":memory:")
	if _, err := s.db.Exec(oauthSchema); err != nil {
		t.Fatal(err)
	}
	s.oauth = true
	public := s.routes("local")
	private := s.consentHandler()
	check := func(h http.Handler, r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: got %d, want %d", r.Method, r.URL.Path, w.Code, status)
		}
		return w
	}
	client := "https://chatgpt.com/oauth/client.json"
	verifier := oauth2.GenerateVerifier()
	q := url.Values{"client_id": {client}, "redirect_uri": {clients[client].Redirect}, "resource": {s.base + "/mcp"}, "state": {"abc+d"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "response_type": {"code"}, "scope": {"all"}}
	authorize := s.base + "/oauth/authorize?" + q.Encode()
	get := func(u string) *http.Request { return httptest.NewRequest("GET", u, nil) }
	post := func(u string, form url.Values) *http.Request {
		r := httptest.NewRequest("POST", u, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	check(public, get(authorize), 404)
	check(public, get(s.base+"/.well-known/oauth-authorization-server"), 200)
	check(public, get(s.base+"/.well-known/oauth-protected-resource/mcp"), 200)
	w := check(public, get(s.base+"/mcp"), 401)
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), "resource_metadata") {
		t.Fatal("missing challenge")
	}
	check(private, get(authorize+"&resource=other"), 400)
	check(private, get(strings.Replace(authorize, "S256", "plain", 1)), 400)
	check(private, get(strings.Replace(authorize, "connector_platform_oauth_redirect", "wrong", 1)), 400)
	w = check(private, get(authorize), 200)
	if w.Header().Get("Referrer-Policy") != "origin" {
		t.Fatal("consent POST requires a non-null Origin")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("insecure consent cookie")
	}
	consent := func(target, origin, decision string, status int) url.Values {
		r := post(target, url.Values{"csrf": {csrf}, "decision": {decision}})
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		resp := check(private, r, status)
		u, err := url.Parse(resp.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	consent(authorize, "https://other.example", "allow", 403)
	consent(authorize+"&extra=x", s.base, "allow", 403)
	if consent(authorize, s.base, "deny", 303).Get("error") != "access_denied" {
		t.Fatal("denial failed")
	}
	result := consent(authorize, s.base, "allow", 303)
	if result.Get("iss") != s.base || result.Get("state") != "abc+d" || result.Get("code") == "" {
		t.Fatal("bad redirect")
	}
	exchange := func(f url.Values, status int) map[string]any {
		t.Helper()
		resp := check(public, post(s.base+"/oauth/token", f), status)
		var v map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	form := url.Values{"client_id": {client}, "code": {result.Get("code")}, "code_verifier": {oauth2.GenerateVerifier()}, "redirect_uri": {clients[client].Redirect}, "grant_type": {"authorization_code"}}
	exchange(form, 400)
	form.Set("code_verifier", verifier)
	form.Set("resource", "https://other.example/mcp")
	exchange(form, 400)
	form.Set("resource", s.base+"/mcp")
	tokens := exchange(form, 200)
	exchange(form, 400)
	access := func(tokens map[string]any, status int) {
		r := httptest.NewRequest("POST", s.base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		r.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Content-Type", "application/json")
		check(public, r, status)
	}
	access(tokens, 200)
	refresh := url.Values{"client_id": {client}, "refresh_token": {tokens["refresh_token"].(string)}, "grant_type": {"refresh_token"}}
	rotated := exchange(refresh, 200)
	access(tokens, 401)
	access(rotated, 200)
	exchange(refresh, 400)
	access(rotated, 401)
}
