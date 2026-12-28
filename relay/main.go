package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

//go:embed web/landing.html
var landingHTML []byte

var envNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

type Field struct {
	Name        string   `json:"name"`
	Label       string   `json:"label,omitempty"`
	Type        string   `json:"type"`
	Placeholder string   `json:"placeholder,omitempty"`
	Options     []string `json:"options,omitempty"`
	Required    bool     `json:"required,omitempty"`
}

type Schema struct {
	Title  string  `json:"title,omitempty"`
	Fields []Field `json:"fields"`
}

type Cipher struct {
	Epk string `json:"epk"`
	Iv  string `json:"iv"`
	Ct  string `json:"ct"`
}

type request struct {
	schema    Schema
	createdAt time.Time
	expiresAt time.Time
	status    string
	cipher    *Cipher
}

type server struct {
	mu         sync.Mutex
	requests   map[string]*request // key: hex(sha256(cap))
	ttl        time.Duration
	maxBody    int64
	maxRecords int
	schemaPage []byte

	rlMu    sync.Mutex
	rl      map[string]*bucket
	rlRate  float64 // tokens per second
	rlBurst float64
}

type bucket struct {
	tokens float64
	last   time.Time
}

type createRequest struct {
	Title      string  `json:"title"`
	TTLSeconds int     `json:"ttl_seconds"`
	Fields     []Field `json:"fields"`
}

func main() {
	listen := envOr("RELAY_LISTEN", ":8080")
	ttlSec := envInt("TTL_SECONDS", 600)
	maxBody := int64(envInt("MAX_BODY_BYTES", 64*1024))
	maxRecords := envInt("MAX_REQUESTS", 10000)

	if ttlSec < 60 {
		ttlSec = 60
	}

	s := &server{
		requests:   make(map[string]*request),
		ttl:        time.Duration(ttlSec) * time.Second,
		maxBody:    maxBody,
		maxRecords: maxRecords,
		schemaPage: indexHTML,
		rl:         make(map[string]*bucket),
		rlRate:     10.0 / 60.0, // sustained 10 creates/min
		rlBurst:    5,
	}

	go s.janitor()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", s.handleCreate)
	mux.HandleFunc("GET /v1/requests/schema", s.handleSchema)
	mux.HandleFunc("POST /v1/requests/submit", s.handleSubmit)
	mux.HandleFunc("GET /v1/requests/result", s.handleResult)
	mux.HandleFunc("POST /v1/requests/ack", s.handleAck)
	mux.HandleFunc("GET /s", s.handlePage)
	mux.HandleFunc("GET /s/", s.handlePage)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /{$}", s.handleLanding)
	mux.HandleFunc("/", s.handleNotFound)

	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	slog.Info("capdrop-relay listening", "addr", listen, "ttl", s.ttl.String(), "max_body", maxBody)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("listen failed", "err", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/s") {
			w.Header().Set("Content-Security-Policy",
				"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) janitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		now := time.Now()
		for k, req := range s.requests {
			if now.After(req.expiresAt) {
				delete(s.requests, k)
			}
		}
		s.mu.Unlock()
		s.pruneBuckets()
	}
}

func (s *server) pruneBuckets() {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	cutoff := time.Now().Add(-10 * time.Minute)
	for ip, b := range s.rl {
		if b.last.Before(cutoff) {
			delete(s.rl, ip)
		}
	}
}

func (s *server) allowCreate(ip string) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	now := time.Now()
	b, ok := s.rl[ip]
	if !ok {
		s.rl[ip] = &bucket{tokens: s.rlBurst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * s.rlRate
	if b.tokens > s.rlBurst {
		b.tokens = s.rlBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func keyFor(cap string) string {
	sum := sha256.Sum256([]byte(cap))
	return hex.EncodeToString(sum[:])
}

func capFrom(r *http.Request) (string, error) {
	cap := strings.TrimSpace(r.Header.Get("X-Capability"))
	if cap == "" {
		return "", errors.New("missing X-Capability header")
	}
	if len(cap) > 256 {
		return "", errors.New("invalid capability")
	}
	return cap, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *server) lookup(cap string) (*request, bool) {
	key := keyFor(cap)
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(req.expiresAt) {
		delete(s.requests, key)
		return nil, false
	}
	return req, true
}

func (s *server) handleCreate(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowCreate(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	cap, err := capFrom(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
	var in createRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := validateSchema(in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	ttl := time.Duration(in.TTLSeconds) * time.Second
	if in.TTLSeconds == 0 {
		ttl = s.ttl
	}
	if ttl < 300*time.Second {
		ttl = 300 * time.Second
	}
	if ttl > 1800*time.Second {
		ttl = 1800 * time.Second
	}

	now := time.Now()
	req := &request{
		schema: Schema{
			Title:  strings.TrimSpace(in.Title),
			Fields: in.Fields,
		},
		createdAt: now,
		expiresAt: now.Add(ttl),
		status:    "pending",
	}

	key := keyFor(cap)
	s.mu.Lock()
	if len(s.requests) >= s.maxRecords {
		// Opportunistic cleanup before rejecting.
		for k, v := range s.requests {
			if now.After(v.expiresAt) {
				delete(s.requests, k)
			}
		}
	}
	if len(s.requests) >= s.maxRecords {
		s.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, "relay is full")
		return
	}
	s.requests[key] = req
	s.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":          true,
		"ttl_seconds": int(ttl.Seconds()),
		"expires_at":  req.expiresAt.UTC().Format(time.RFC3339),
	})
}

func validateSchema(in createRequest) error {
	if len(in.Fields) == 0 {
		return errors.New("fields must not be empty")
	}
	if len(in.Fields) > 32 {
		return errors.New("too many fields")
	}
	if len(in.Title) > 200 {
		return errors.New("title too long")
	}
	seen := make(map[string]bool, len(in.Fields))
	for i, f := range in.Fields {
		if !envNameRE.MatchString(f.Name) {
			return fmt.Errorf("field %d: name must be an environment variable name ([A-Z_][A-Z0-9_]*)", i)
		}
		if seen[f.Name] {
			return fmt.Errorf("field %d: duplicate name %s", i, f.Name)
		}
		seen[f.Name] = true
		if len(f.Label) > 100 || len(f.Placeholder) > 100 {
			return fmt.Errorf("field %d: label/placeholder too long", i)
		}
		switch f.Type {
		case "password", "text", "url":
			if len(f.Options) > 0 {
				return fmt.Errorf("field %d: options only allowed for choice", i)
			}
		case "choice":
			if len(f.Options) == 0 || len(f.Options) > 50 {
				return fmt.Errorf("field %d: choice requires 1-50 options", i)
			}
			for _, o := range f.Options {
				if strings.TrimSpace(o) == "" || len(o) > 100 {
					return fmt.Errorf("field %d: invalid choice option", i)
				}
			}
		default:
			return fmt.Errorf("field %d: unsupported type %q", i, f.Type)
		}
	}
	return nil
}

func (s *server) handleSchema(w http.ResponseWriter, r *http.Request) {
	cap, err := capFrom(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	req, ok := s.lookup(cap)
	if !ok {
		writeErr(w, http.StatusNotFound, "request not found or expired")
		return
	}
	s.mu.Lock()
	resp := struct {
		Title  string  `json:"title,omitempty"`
		Fields []Field `json:"fields"`
		Status string  `json:"status"`
	}{req.schema.Title, req.schema.Fields, req.status}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	cap, err := capFrom(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
	var c Cipher
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := validateCipher(&c); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	key := keyFor(cap)
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[key]
	if !ok || time.Now().After(req.expiresAt) {
		delete(s.requests, key)
		writeErr(w, http.StatusNotFound, "request not found or expired")
		return
	}
	if req.status != "pending" {
		writeErr(w, http.StatusConflict, "already submitted")
		return
	}
	req.cipher = &c
	req.status = "submitted"
	w.WriteHeader(http.StatusNoContent)
}

func validateCipher(c *Cipher) error {
	if c.Epk == "" || c.Iv == "" || c.Ct == "" {
		return errors.New("epk, iv and ct are required")
	}
	if len(c.Epk) > 256 || len(c.Iv) > 64 || len(c.Ct) > 90000 {
		return errors.New("ciphertext too large")
	}
	return nil
}

func (s *server) handleResult(w http.ResponseWriter, r *http.Request) {
	cap, err := capFrom(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	req, ok := s.lookup(cap)
	if !ok {
		writeErr(w, http.StatusNotFound, "request not found or expired")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.status != "submitted" || req.cipher == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "pending"})
		return
	}
	resp := struct {
		Status string `json:"status"`
		Epk    string `json:"epk"`
		Iv     string `json:"iv"`
		Ct     string `json:"ct"`
	}{"submitted", req.cipher.Epk, req.cipher.Iv, req.cipher.Ct}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleAck(w http.ResponseWriter, r *http.Request) {
	cap, err := capFrom(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	key := keyFor(cap)
	s.mu.Lock()
	delete(s.requests, key)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handlePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.schemaPage)
}

func (s *server) handleLanding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(landingHTML)
}

func (s *server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(landingHTML)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
