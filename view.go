package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed view.html
var page string
var viewer = template.Must(template.New("viewer").Parse(page))

func requested(r *http.Request) (lookup, bool) {
	key := lookup{Path: r.PathValue("path")}
	if v := r.PathValue("version"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || strconv.Itoa(n) != v {
			return key, false
		}
		key.Version = n
	}
	return key, validPath.MatchString(key.Path)
}

func serverError(w http.ResponseWriter, err error) {
	log.Print(err)
	http.Error(w, "Internal error", 500)
}

//go:embed index.html
var indexHTML string
var indexPage = template.Must(template.New("index").Parse(indexHTML))

func (s *store) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	items, err := s.list(r.Context(), "")
	if err != nil {
		serverError(w, err)
		return
	}
	items = slices.DeleteFunc(items, func(item revision) bool { return item.Deleted })
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := indexPage.Execute(w, items); err != nil {
		log.Print(err)
	}
}

func (s *store) view(w http.ResponseWriter, r *http.Request) {
	key, ok := requested(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	items, err := s.list(r.Context(), key.Path)
	if err != nil {
		serverError(w, err)
		return
	}
	if len(items) == 0 || key.Version > len(items) || items[0].Deleted {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	latest := items[0]
	selected := latest
	if key.Version != 0 {
		selected = items[len(items)-key.Version]
	}
	setVersion(r, selected.Version)
	if selected.Deleted {
		http.NotFound(w, r)
		return
	}
	if latest.Path != key.Path {
		target := "/" + latest.Path
		if key.Version != 0 {
			target += "/v/" + strconv.Itoa(key.Version)
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Add("Vary", "Sec-Fetch-Dest")
	nonce := rand.Text()
	// A link in the sandbox navigates its own frame. Hand the resolved URL
	// to the outer viewer without rendering another viewer inside it.
	if r.Header.Get("Sec-Fetch-Dest") == "iframe" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; frame-ancestors 'self'; base-uri 'none'")
		fmt.Fprintf(w, `<!doctype html><meta name="color-scheme" content="light dark">
<style nonce="%[1]s">html{background:#fff}@media(prefers-color-scheme:dark){html{background:#151515}}</style>
<script nonce="%[1]s">parent.postMessage({artifactURL:location.href},location.origin)</script>`, nonce)
		return
	}
	w.Header().Set("Content-Security-Policy", "script-src 'nonce-"+nonce+"'; connect-src 'self'; default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	err = viewer.Execute(w, struct {
		Nonce            string
		Current, Latest  revision
		History          []revision
		Pinned, Download bool
	}{nonce, selected, latest, items, key.Version != 0, selected.MediaType == "application/pdf" || selected.MediaType == "application/octet-stream"})
	if err != nil {
		log.Print(err)
	}
}

func (s *store) raw(w http.ResponseWriter, r *http.Request) {
	key, ok := requested(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// Check the selected file and its latest revision in the same snapshot.
	var rev revision
	var b []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT path,media_type,body FROM revisions AS r WHERE `+byPath+`
 AND version=? AND deleted=0 AND
 (SELECT deleted FROM revisions WHERE artifact=r.artifact ORDER BY version DESC LIMIT 1)=0`, key.Path, key.Version).Scan(&rev.Path, &rev.MediaType, &b)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' https:; style-src 'unsafe-inline' https:; img-src data: blob: https: 'self'; font-src data: https:; media-src data: blob: https:; connect-src https:; frame-ancestors 'self'; base-uri 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	typ := rev.MediaType
	if strings.HasPrefix(typ, "text/") {
		typ += "; charset=utf-8"
	}
	if typ == "application/octet-stream" || typ == "application/pdf" {
		w.Header().Set("Content-Disposition", "attachment")
	}
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, rev.Path, time.Time{}, bytes.NewReader(b))
}

// Subscribe before reading the current version so a concurrent save cannot
// fall between the initial snapshot and the first notification.
func (s *store) events(w http.ResponseWriter, r *http.Request) {
	key, ok := requested(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctrl := http.NewResponseController(w)
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	var sent int
	for {
		s.mu.Lock()
		changed := s.changed
		s.mu.Unlock()
		var version int
		var deleted bool
		err := s.db.QueryRowContext(r.Context(), "SELECT version,deleted FROM revisions WHERE "+byPath+" ORDER BY version DESC LIMIT 1", key.Path).Scan(&version, &deleted)
		if err != nil {
			if sent == 0 && errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
			} else if sent == 0 {
				serverError(w, err)
			}
			return
		}
		setVersion(r, version)
		if deleted {
			if sent == 0 {
				http.NotFound(w, r)
			} else {
				fmt.Fprintf(w, "data: %d\n\n", version)
				ctrl.Flush()
			}
			return
		}
		if sent == 0 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Accel-Buffering", "no")
		}
		if version != sent {
			fmt.Fprintf(w, "data: %d\n\n", version)
			sent = version
			if ctrl.Flush() != nil {
				return
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-changed:
		case <-heartbeat.C:
			ctrl.SetWriteDeadline(time.Now().Add(time.Minute))
			fmt.Fprint(w, ": keepalive\n\n")
			if ctrl.Flush() != nil {
				return
			}
		}
	}
}
