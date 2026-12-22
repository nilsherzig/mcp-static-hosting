package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Only allow known public clients. Never fetch client-supplied URLs.
var clients = map[string]struct{ Name, Redirect string }{
	"https://chatgpt.com/oauth/client.json":             {"ChatGPT", "https://chatgpt.com/connector_platform_oauth_redirect"},
	"https://claude.ai/oauth/mcp-oauth-client-metadata": {"Claude", "https://claude.ai/api/mcp/auth_callback"},
}

const oauthSchema = `
CREATE TABLE IF NOT EXISTS oauth_codes (
 digest BLOB PRIMARY KEY, client TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_sessions (
 id TEXT PRIMARY KEY, client TEXT NOT NULL, access BLOB UNIQUE NOT NULL, access_expires INTEGER NOT NULL,
 refresh BLOB UNIQUE NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_rotated (
 digest BLOB PRIMARY KEY, session TEXT NOT NULL, expires INTEGER NOT NULL
);`

func digest(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

func sendJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *store) oauthRoutes(mux *http.ServeMux) {
	metadata := func(w http.ResponseWriter, r *http.Request) {
		sendJSON(w, 200, map[string]any{
			"resource": s.base + "/mcp", "authorization_servers": []string{s.base}, "scopes_supported": []string{"all"}, "bearer_methods_supported": []string{"header"},
		})
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", metadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", metadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		sendJSON(w, 200, map[string]any{
			"issuer": s.base, "authorization_endpoint": s.base + "/oauth/authorize", "token_endpoint": s.base + "/oauth/token",
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
			"client_id_metadata_document_supported": true, "authorization_response_iss_parameter_supported": true, "scopes_supported": []string{"all"},
		})
	})
	mux.Handle("POST /oauth/token", http.MaxBytesHandler(http.HandlerFunc(s.exchange), 16384))
}

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect {{.Client}}</title>
<style>
body{background:#fafafa;color:#222;font:15px/1.55 system-ui;margin:0;padding:16px}
main{max-width:410px;margin:10vh auto;background:white;border:1px solid #e1e1e1;padding:clamp(20px,5vw,32px);border-radius:12px}
h1{font-size:24px;line-height:1.2;margin:8px 0 20px}
small{color:#626262;font-weight:600}
form{display:flex;flex-wrap:wrap;gap:10px;margin-top:24px}
button{color:white;background:#222;font:inherit;font-weight:550;border:1px solid transparent;border-radius:8px;padding:8px 16px;cursor:pointer}
button+button{background:white;border-color:#d4d4d4;color:#333}
button:hover{background:#454545}
button+button:hover{background:#ececec}
button:focus-visible{outline:2px solid #888;outline-offset:3px}
@media(prefers-color-scheme:dark){
  body{background:#151515;color:#ececec}
  main{background:#191919;border-color:#343434}
  small{color:#bababa}
  button{background:#ececec;color:#191919}
  button+button{background:#242424;color:#e5e5e5;border-color:#454545}
  button:hover{background:white}
  button+button:hover{background:#383838}
}
</style></head>
<body><main><small>MCP Static Hosting</small><h1>Connect {{.Client}}?</h1>
<p>Grant access to all tools, including future tools. {{.Client}} can read, publish, rename, unpublish and restore files.</p>
<p>Published files and all their versions are visible after sign-in. Taking a file offline keeps its history.</p>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="allow">Allow access</button> <button name="decision" value="deny">Cancel</button></form>
</main></body></html>`))

const cookieName = "__Host-static-consent"

// Only the authenticated reverse proxy may reach this listener. Never mount
// this handler on the public server, even when the proxy is unavailable.
func (s *store) consentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/oauth/authorize", http.MaxBytesHandler(http.HandlerFunc(s.authorize), 8192))
	return mux
}

func (s *store) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Referrer-Policy", "origin")
	if r.Method != "GET" && r.Method != "POST" {
		http.Error(w, "Method not allowed", 405)
		return
	}
	q := r.URL.Query()
	id := q.Get("client_id")
	client, ok := clients[id]
	challenge := q.Get("code_challenge")
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	if !ok || q.Get("redirect_uri") != client.Redirect || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || err != nil || len(decoded) != 32 || len(challenge) != 43 ||
		!s.validTarget(q) || len(r.URL.RawQuery) > 8192 {
		http.Error(w, "Invalid authorization request", 400)
		return
	}
	cookie := &http.Cookie{Name: cookieName, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 300}
	logger(r.Context()).Info("oauth consent", "client", client.Name, "method", r.Method)
	if r.Method == "GET" {
		nonce := rand.Text()
		cookie.Value = base64.RawURLEncoding.EncodeToString(digest(nonce + r.URL.RawQuery))
		http.SetCookie(w, cookie)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		consentPage.Execute(w, struct{ Client, CSRF string }{client.Name, nonce})
		return
	}
	stored, err := r.Cookie(cookieName)
	nonce := r.PostFormValue("csrf")
	want := base64.RawURLEncoding.EncodeToString(digest(nonce + r.URL.RawQuery))
	if err != nil || nonce == "" || r.Header.Get("Origin") != s.base || subtle.ConstantTimeCompare([]byte(stored.Value), []byte(want)) != 1 {
		http.Error(w, "Invalid or expired confirmation", 403)
		return
	}
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
	params := url.Values{"iss": {s.base}}
	if q.Has("state") {
		params.Set("state", q.Get("state"))
	}
	if r.PostFormValue("decision") == "allow" {
		if _, err := s.db.ExecContext(r.Context(), `DELETE FROM oauth_codes WHERE expires<=unixepoch();
 DELETE FROM oauth_sessions WHERE expires<=unixepoch();
 DELETE FROM oauth_rotated WHERE expires<=unixepoch();`); err != nil {
			serverError(w, err)
			return
		}
		code := rand.Text() + rand.Text()
		_, err = s.db.ExecContext(r.Context(), "INSERT INTO oauth_codes VALUES(?,?,?,?)", digest(code), id, challenge, time.Now().Add(2*time.Minute).Unix())
		if err != nil {
			serverError(w, err)
			return
		}
		params.Set("code", code)
	} else {
		params.Set("error", "access_denied")
	}
	logger(r.Context()).Info("oauth decision", "client", client.Name, "allowed", params.Has("code"))
	http.Redirect(w, r, client.Redirect+"?"+params.Encode(), http.StatusSeeOther)
}

func (s *store) validTarget(q url.Values) bool {
	for _, k := range []string{"resource", "scope", "client_id", "redirect_uri", "code_challenge", "grant_type", "code", "refresh_token", "code_verifier"} {
		if len(q[k]) > 1 {
			return false
		}
	}
	return (!q.Has("resource") || q.Get("resource") == s.base+"/mcp") && (!q.Has("scope") || q.Get("scope") == "all" || q.Get("scope") == "")
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *store) exchange(w http.ResponseWriter, r *http.Request) {
	fail := func(code string) {
		logger(r.Context()).Warn("oauth exchange rejected", "reason", code)
		sendJSON(w, 400, map[string]string{"error": code})
	}
	if r.ParseForm() != nil || !s.validTarget(r.PostForm) {
		fail("invalid_request")
		return
	}
	form := r.PostForm
	id := form.Get("client_id")
	client, ok := clients[id]
	if !ok || form.Has("client_secret") || r.Header.Get("Authorization") != "" {
		fail("invalid_client")
		return
	}
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		serverError(w, err)
		return
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	access, refresh := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	session := rand.Text()
	expires := now + 30*86400
	switch form.Get("grant_type") {
	case "authorization_code":
		verifier := form.Get("code_verifier")
		if form.Get("redirect_uri") != client.Redirect || !verifierPattern.MatchString(verifier) {
			fail("invalid_grant")
			return
		}
		var used int
		err = tx.QueryRow("DELETE FROM oauth_codes WHERE digest=? AND client=? AND challenge=? AND expires>? RETURNING 1",
			digest(form.Get("code")), id, oauth2.S256ChallengeFromVerifier(verifier), now).Scan(&used)
	case "refresh_token":
		old := digest(form.Get("refresh_token"))
		err = tx.QueryRow("DELETE FROM oauth_sessions WHERE refresh=? AND client=? AND expires>? RETURNING id,expires", old, id, now).Scan(&session, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.Exec("DELETE FROM oauth_sessions WHERE client=? AND id=(SELECT session FROM oauth_rotated WHERE digest=?)", id, old)
			if err == nil {
				err = tx.Commit()
			}
			if err != nil {
				serverError(w, err)
				return
			}
			fail("invalid_grant")
			return
		}
		if err == nil {
			_, err = tx.Exec("INSERT INTO oauth_rotated VALUES(?,?,?)", old, session, expires)
		}
	default:
		fail("unsupported_grant_type")
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		fail("invalid_grant")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	ttl := min(int64(3600), expires-now)
	_, err = tx.Exec("INSERT INTO oauth_sessions VALUES(?,?,?,?,?,?)", session, id, digest(access), now+ttl, digest(refresh), expires)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverError(w, err)
		return
	}
	logger(r.Context()).Info("oauth exchange", "client", client.Name, "grant_type", form.Get("grant_type"))
	sendJSON(w, 200, map[string]any{"token_type": "Bearer", "access_token": access, "expires_in": ttl, "refresh_token": refresh, "scope": "all"})
}

func (s *store) authenticated(r *http.Request, token string) bool {
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || bearer == "" {
		return false
	}
	client := "shared-token"
	if subtle.ConstantTimeCompare([]byte(bearer), []byte(token)) != 1 {
		if !s.oauth {
			return false
		}
		var id string
		if err := s.db.QueryRowContext(r.Context(), "SELECT client FROM oauth_sessions WHERE access=? AND access_expires>?", digest(bearer), time.Now().Unix()).Scan(&id); err != nil {
			return false
		}
		known, ok := clients[id]
		if !ok {
			return false
		}
		client = known.Name
	}
	if info, ok := r.Context().Value(requestKey{}).(*requestInfo); ok {
		info.log = info.log.With("client", client)
	}
	return true
}

func (s *store) challenge(w http.ResponseWriter) {
	challenge := "Bearer"
	if s.oauth {
		challenge += fmt.Sprintf(` resource_metadata="%s/.well-known/oauth-protected-resource/mcp", scope="all"`, s.base)
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "Unauthorized", 401)
}
