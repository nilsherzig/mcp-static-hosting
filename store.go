package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const maxSize = 50 << 20

type store struct {
	uploads uploads
	oauth   bool
	db      *sql.DB
	base    string
	mu      sync.Mutex
	changed chan struct{}
}

func openStore(file, base string) (*store, error) {
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	// Serialize read-modify-write transactions for this single-instance service.
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS revisions (
  artifact TEXT NOT NULL,
  version INTEGER NOT NULL,
  path TEXT NOT NULL,
  name TEXT NOT NULL,
  updated TEXT NOT NULL,
  media_type TEXT NOT NULL,
  body BLOB NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (artifact, version)
 );
 CREATE INDEX IF NOT EXISTS paths ON revisions(path, artifact);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	var hasDeleted bool
	if err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('revisions') WHERE name='deleted')").Scan(&hasDeleted); err == nil && !hasDeleted {
		_, err = db.Exec("ALTER TABLE revisions ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &store{db: db, base: base, changed: make(chan struct{})}, nil
}

type revision struct {
	Size       int       `json:"size_bytes"`
	Deleted    bool      `json:"deleted"`
	Path       string    `json:"path"`
	Name       string    `json:"name"`
	Version    int       `json:"version"`
	Updated    time.Time `json:"updated_at"`
	MediaType  string    `json:"media_type"`
	URL        string    `json:"url"`
	VersionURL string    `json:"version_url"`
	RawURL     string    `json:"raw_url"`
}

type fileData struct {
	revision
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

type lookup struct {
	metadataOnly bool
	limitRead    bool
	Chunk        int    `json:"chunk_number,omitempty" jsonschema:"One-based 1 MiB chunk, always base64. Stop after a short chunk or the last byte indicated by size_bytes."`
	Path         string `json:"path" jsonschema:"Artifact path without leading slash"`
	Version      int    `json:"version,omitempty" jsonschema:"Positive version number. Omit for latest."`
}

type deletion struct {
	Path     string `json:"path" jsonschema:"Current artifact path."`
	Expected int    `json:"expected_version" jsonschema:"Current version from artifact_get."`
}

type change struct {
	remove    bool
	UploadID  string  `json:"upload_id,omitempty" jsonschema:"Completed artifact_upload_chunk ID instead of content and encoding."`
	Restore   int     `json:"restore_version,omitempty" jsonschema:"Copy content and media type from this positive version into a new revision. Keeps the current name and path unless explicitly changed."`
	Path      string  `json:"path" jsonschema:"Current path or desired path on creation. Use lowercase letters, digits, dots, underscores or hyphens. Start with a letter or digit. Max 100 characters."`
	Expected  int     `json:"expected_version" jsonschema:"0 creates a new artifact. Otherwise supply the current version from artifact_get."`
	Name      string  `json:"name,omitempty" jsonschema:"Display name. Defaults to path on creation."`
	NewPath   string  `json:"new_path,omitempty" jsonschema:"Move an existing artifact. Previous paths remain reserved aliases."`
	Content   *string `json:"content,omitempty" jsonschema:"Complete file up to 50 MiB after decoding. Use base64 for binary or heavily escaped text. Omit for metadata changes or restore_version."`
	MediaType string  `json:"media_type,omitempty" jsonschema:"Defaults to text/html on creation. Also supports text/plain, text/css, text/javascript, application/json, image/png, image/jpeg, image/gif, image/webp, image/svg+xml, application/pdf and application/octet-stream."`
	Encoding  string  `json:"encoding,omitempty" jsonschema:"utf-8 (default) or base64 for binary data"`
}

var validPath = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

func (r *revision) links(base string) {
	if r.Deleted {
		r.URL, r.VersionURL, r.RawURL = "", "", ""
		return
	}
	r.URL = base + "/" + r.Path
	r.VersionURL = fmt.Sprintf("%s/v/%d", r.URL, r.Version)
	r.RawURL = r.VersionURL + "/raw"
}

type reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

const fields = "path,name,version,updated,media_type,deleted"
const readFields = fields + ",length(body)"
const byPath = "artifact=(SELECT artifact FROM revisions WHERE path=? LIMIT 1)"

func (s *store) read(ctx context.Context, q reader, key lookup) (string, revision, []byte, error) {
	var id, stamp string
	var r revision
	var body []byte
	const query = "SELECT artifact," + readFields + `,CASE
 WHEN ? THEN NULL
 WHEN ?>0 THEN substr(body,?,?)
 WHEN ? AND length(body)>? THEN NULL
 ELSE body END FROM revisions WHERE ` + byPath + " AND (?=0 OR version=?) ORDER BY version DESC LIMIT 1"
	err := q.QueryRowContext(ctx, query, key.metadataOnly, key.Chunk, 1+(key.Chunk-1)*chunkSize, chunkSize, key.limitRead, 4<<20, key.Path, key.Version, key.Version).Scan(&id, &r.Path, &r.Name, &r.Version, &stamp, &r.MediaType, &r.Deleted, &r.Size, &body)
	if err == nil && key.limitRead && key.Chunk == 0 && r.Size > 4<<20 {
		return "", r, nil, errors.New("use chunk_number starting at 1 for files over 4 MiB")
	}
	if err != nil {
		return "", r, nil, err
	}
	r.Updated, err = time.Parse(time.RFC3339Nano, stamp)
	r.links(s.base)
	return id, r, body, err
}

func (s *store) list(ctx context.Context, path string) ([]revision, error) {
	query := "SELECT " + readFields + " FROM revisions "
	var args []any
	if path == "" {
		query += "AS r WHERE version=(SELECT max(version) FROM revisions WHERE artifact=r.artifact)"
	} else {
		query += "WHERE " + byPath + " ORDER BY version DESC"
		args = append(args, path)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []revision{}
	for rows.Next() {
		var r revision
		var stamp string
		if err := rows.Scan(&r.Path, &r.Name, &r.Version, &stamp, &r.MediaType, &r.Deleted, &r.Size); err != nil {
			return nil, err
		}
		r.Updated, err = time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, err
		}
		r.links(s.base)
		result = append(result, r)
	}
	if path == "" {
		// RFC3339Nano omits trailing zeros, so lexical order can misorder subsecond edits.
		slices.SortFunc(result, func(a, b revision) int {
			if n := b.Updated.Compare(a.Updated); n != 0 {
				return n
			}
			return strings.Compare(a.Path, b.Path)
		})
	}
	return result, rows.Err()
}

func (s *store) save(ctx context.Context, c change) (revision, error) {
	var zero revision
	if c.UploadID != "" && (c.Content != nil || c.Encoding != "" || c.Restore != 0 || c.remove) {
		return zero, errors.New("upload_id replaces content and cannot be combined with encoding or restore_version")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	id, r, body, err := s.read(ctx, tx, lookup{Path: c.Path, metadataOnly: c.Content != nil || c.UploadID != "" || c.remove || c.Restore != 0})
	if errors.Is(err, sql.ErrNoRows) {
		if c.Expected != 0 || (c.Content == nil && c.UploadID == "") || c.NewPath != "" {
			return zero, errors.New("new artifacts require expected_version 0, path and content")
		}
		id = rand.Text()
		r = revision{Name: c.Path, Path: c.Path, MediaType: "text/html"}
	} else if err != nil {
		return zero, err
	}
	if c.Expected != r.Version || c.Path != r.Path {
		logger(ctx).Warn("artifact conflict", "path", r.Path, "current_version", r.Version, "expected_version", c.Expected)
		return zero, fmt.Errorf("path in use or stale version, fetch %q (currently v%d) before updating", r.Path, r.Version)
	}
	if r.Deleted && c.Restore == 0 {
		return zero, errors.New("artifact is offline, use restore_version with a file revision to republish all versions")
	}
	r.Deleted = c.remove
	if c.NewPath != "" {
		var taken bool
		err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM revisions WHERE path=? AND artifact<>?)", c.NewPath, id).Scan(&taken)
		if err != nil {
			return zero, err
		}
		if taken {
			return zero, errors.New("path already in use")
		}
		r.Path = c.NewPath
	}
	if !validPath.MatchString(r.Path) || r.Path == "mcp" {
		return zero, errors.New("invalid or reserved path")
	}
	if c.Name != "" {
		r.Name = strings.TrimSpace(c.Name)
	}
	if r.Name == "" || len(r.Name) > 256 {
		return zero, errors.New("name must be 1–256 bytes")
	}
	if c.MediaType != "" {
		r.MediaType = c.MediaType
	}
	if c.remove {
		body = []byte{}
	} else if c.Restore != 0 {
		if c.Restore < 1 || c.Content != nil || c.MediaType != "" || c.Encoding != "" {
			return zero, errors.New("restore_version requires a positive version and no content, media_type or encoding")
		}
		err = tx.QueryRowContext(ctx, "SELECT media_type,body FROM revisions WHERE artifact=? AND version=? AND deleted=0", id, c.Restore).Scan(&r.MediaType, &body)
		if errors.Is(err, sql.ErrNoRows) {
			return zero, errors.New("version not found")
		}
		if err != nil {
			return zero, err
		}
	} else if c.UploadID != "" {
		body, err = s.uploads.complete(c.UploadID)
		if err != nil {
			return zero, err
		}
	} else if c.Content == nil {
		if c.Encoding != "" || c.Name == "" && c.NewPath == "" && c.MediaType == "" {
			return zero, errors.New("provide content or a metadata change")
		}
	} else {
		switch c.Encoding {
		case "", "utf-8":
			body = []byte(*c.Content)
		case "base64":
			body, err = base64.StdEncoding.DecodeString(*c.Content)
			if err != nil {
				return zero, err
			}
		default:
			return zero, errors.New("encoding must be utf-8 or base64")
		}
	}
	if len(body) > maxSize {
		return zero, errors.New("file exceeds 50 MiB")
	}
	switch r.MediaType {
	case "text/html", "text/plain", "text/css", "text/javascript", "application/json", "image/svg+xml":
		if !utf8.Valid(body) {
			return zero, errors.New("text requires UTF-8")
		}
	case "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "application/octet-stream":
	default:
		return zero, errors.New("unsupported media type")
	}
	r.Size = len(body)
	r.Version++
	r.Updated = time.Now().UTC()
	r.links(s.base)
	_, err = tx.ExecContext(ctx, "INSERT INTO revisions (artifact,"+fields+",body) VALUES(?,?,?,?,?,?,?,?)", id, r.Path, r.Name, r.Version, r.Updated.Format(time.RFC3339Nano), r.MediaType, r.Deleted, body)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	if c.UploadID != "" {
		s.uploads.finish(c.UploadID)
	}
	logger(ctx).Info("artifact saved", "deleted", r.Deleted, "path", r.Path, "version", r.Version, "restored_from", c.Restore, "moved", c.Path != r.Path, "size", len(body), "media_type", r.MediaType)
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	return r, nil
}
