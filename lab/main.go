// nullconsole-lab emulates the SonicWall SMA 1000 Appliance Management Console
// REST API for the CVE-2026-152654 lab.
//
// MODE=vuln    12.4.3-03670 behaviour: the authentication filter matches the
//
//	raw request path, while the REST router resolves the path after
//	stripping matrix parameters and dot segments. A request such as
//	/.;/Console/SystemStatus misses the filter and reaches the
//	protected resource.
//
// MODE=patched 12.4.3-04052 behaviour: the filter matches the canonical path
//
//	(matrix parameters removed, dot segments resolved), so the same
//	alternate path requires authentication just like /Console/*.
//
// The lab speaks HTTPS with an in-memory self-signed certificate and exposes a
// subset of the documented SMA1000 management API surface:
//
//	GET  /Console/SystemStatus
//	GET  /Console/UserSessions
//	GET  /Console/Troubleshooting/Routes
//	GET  /Console/Extensions
//	GET  /Console/Export
//	GET  /Console/SSH          PUT /Console/SSH
//	GET  /Console/ICMP         PUT /Console/ICMP?enabled=true
//	GET  /Console/PendingChanges
//	POST /Console/PendingChanges/Apply
//	POST /Console/Restart
//
// Authentication accepts either X-API-Key or HTTP Basic, like the appliance.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	labUser        = `local\admin`
	labPassword    = "LabPassw0rd!"
	labAPIKey      = "9fc53abb-0041-47eb-afc4-9ed08e23ff2f"
	maxRequestBody = 1 << 20
)

var (
	mode   = envOr("MODE", "vuln")
	listen = envOr("LISTEN", ":8443")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

type sshConfig struct {
	Enabled        bool     `json:"enabled"`
	AllowedHosts   []string `json:"allowedHosts"`
	AuthorizedKeys []string `json:"authorizedKeys"`
	ShellAccess    bool     `json:"shellAccess"`
}

type icmpConfig struct {
	Enabled bool `json:"enabled"`
}

type lab struct {
	mode    string
	started time.Time

	mu          sync.Mutex
	ssh         sshConfig
	pendingSSH  *sshConfig
	icmp        icmpConfig
	pendingICMP *icmpConfig
}

func newLab(m string) *lab {
	return &lab{
		mode:    m,
		started: time.Now(),
		ssh: sshConfig{
			Enabled:        false,
			AllowedHosts:   []string{},
			AuthorizedKeys: []string{},
			ShellAccess:    true,
		},
	}
}

// rawPath strips the query string from the request target exactly as received.
// RequestURI is used instead of r.URL.Path because Go's URL parser keeps the
// raw escaping and path parameters; the filter/router split below is the point
// of the lab.
func rawPath(requestURI string) string {
	p := requestURI
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		if u, err := url.Parse(p); err == nil {
			p = u.EscapedPath()
		}
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	return p
}

// canonicalPath mirrors the vulnerable container/router pipeline: percent
// decoding, matrix-parameter stripping per segment, then dot-segment cleanup.
// /.;/Console/SystemStatus -> /Console/SystemStatus
// /x/..;/Console/SystemStatus -> /Console/SystemStatus
// //Console/SystemStatus -> /Console/SystemStatus
func canonicalPath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			segs[i] = seg[:j]
		}
	}
	joined := strings.Join(segs, "/")
	if !strings.HasPrefix(joined, "/") {
		joined = "/" + joined
	}
	cleaned := path.Clean(joined)
	if cleaned == "." || cleaned == "" {
		return "/"
	}
	return cleaned
}

func protectedPath(p string) bool {
	return p == "/Console" || strings.HasPrefix(p, "/Console/")
}

func (l *lab) requiresAuth(requestURI string) bool {
	raw := rawPath(requestURI)
	if l.mode == "patched" {
		return protectedPath(canonicalPath(raw))
	}
	return protectedPath(raw)
}

func (l *lab) authenticated(r *http.Request) bool {
	// The appliance gives X-API-Key precedence when both headers are present.
	if keys, ok := r.Header["X-Api-Key"]; ok {
		key := ""
		if len(keys) > 0 {
			key = keys[0]
		}
		return subtle.ConstantTimeCompare([]byte(key), []byte(labAPIKey)) == 1
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(labUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(labPassword)) == 1
	return uOK && pOK
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "SMA/12.4")

	raw := rawPath(r.RequestURI)
	if raw == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
		return
	}

	canon := canonicalPath(raw)
	if canon == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<!doctype html><title>SonicWall SMA 1000 Appliance Management Console</title><h1>Appliance Management Console</h1>")
		return
	}

	if l.requiresAuth(r.RequestURI) && !l.authenticated(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="SMA Management Console"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":   "unauthorized",
			"message": "Administrator authentication required",
		})
		return
	}

	if !protectedPath(canon) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	l.route(w, r, canon)
}

func (l *lab) route(w http.ResponseWriter, r *http.Request, canon string) {
	switch {
	case canon == "/Console/SystemStatus":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		l.systemStatus(w)

	case canon == "/Console/SSH":
		l.handleSSH(w, r)

	case canon == "/Console/ICMP":
		l.handleICMP(w, r)

	case canon == "/Console/PendingChanges":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		l.mu.Lock()
		names := l.pendingNamesLocked()
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"pendingChanges": names})

	case canon == "/Console/PendingChanges/Apply":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		l.mu.Lock()
		names := l.applyLocked()
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"applied": names, "restartPending": false})

	case canon == "/Console/UserSessions":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"sessions": []map[string]any{
				{
					"id":            "node01lab000000000000000000000000.node0",
					"user":          `local\admin`,
					"role":          "Primary Admin",
					"address":       "127.0.0.1",
					"loginTime":     l.started.UTC().Format(time.RFC3339),
					"lastActivity":  time.Now().UTC().Format(time.RFC3339),
					"consoleAction": "Dashboard",
				},
			},
		})

	case canon == "/Console/Troubleshooting/Routes":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"routes": []map[string]any{
				{"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "interface": "eth0", "metric": 10},
				{"destination": "192.0.2.0/24", "gateway": "0.0.0.0", "interface": "eth0", "metric": 0},
				{"destination": "10.88.0.0/16", "gateway": "192.0.2.254", "interface": "eth0", "metric": 20},
			},
		})

	case canon == "/Console/Extensions":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"extensions": []map[string]any{}})

	case canon == "/Console/Export":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		l.handleExport(w)

	case canon == "/Console/Restart":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		l.mu.Lock()
		l.started = time.Now()
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"restartPending": true})

	case canon == "/Console/CentralManagement/ManagedSettings":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"managedSettings": map[string]any{"enabled": false}})

	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (l *lab) systemStatus(w http.ResponseWriter) {
	fw := "12.4.3-03670"
	if l.mode == "patched" {
		fw = "12.4.3-04052"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"model":          "SMA 8200v",
		"firmware":       fw,
		"build":          fw,
		"hostname":       "sma8200v-lab",
		"serialNumber":   "LAB8200V00001",
		"uptimeSeconds":  int64(time.Since(l.started).Seconds()),
		"managementPort": 8443,
		"apiVersion":     "12.4",
	})
}

func (l *lab) handleSSH(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		l.mu.Lock()
		cfg := l.ssh
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, cfg)

	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		var cfg sshConfig
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if cfg.AllowedHosts == nil {
			cfg.AllowedHosts = []string{}
		}
		if cfg.AuthorizedKeys == nil {
			cfg.AuthorizedKeys = []string{}
		}
		for _, k := range cfg.AuthorizedKeys {
			if len(k) > 16<<10 {
				writeError(w, http.StatusBadRequest, "authorized key too long")
				return
			}
		}
		l.mu.Lock()
		l.pendingSSH = &cfg
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (l *lab) handleICMP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		l.mu.Lock()
		cfg := l.icmp
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, cfg)

	case http.MethodPut:
		q := r.URL.Query()
		val := q.Get("enabled")
		if val == "" {
			val = q.Get("Enabled")
		}
		var enabled bool
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "1", "true", "yes":
			enabled = true
		case "0", "false", "no":
			enabled = false
		default:
			writeError(w, http.StatusBadRequest, "enabled query parameter required")
			return
		}
		cfg := icmpConfig{Enabled: enabled}
		l.mu.Lock()
		l.pendingICMP = &cfg
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (l *lab) handleExport(w http.ResponseWriter) {
	l.mu.Lock()
	payload := map[string]any{
		"format": "SMA1000-AEA-LAB",
		"mode":   l.mode,
		"ssh":    l.ssh,
		"icmp":   l.icmp,
		"system": map[string]any{
			"model":    "SMA 8200v",
			"firmware": map[bool]string{true: "12.4.3-04052", false: "12.4.3-03670"}[l.mode == "patched"],
			"hostname": "sma8200v-lab",
		},
	}
	l.mu.Unlock()
	body, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="SonicWallSMAAppliance-12.4.3.aea"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("SMA1000-AEA-LAB\x00\x01"))
	_, _ = w.Write(body)
	_, _ = w.Write([]byte("\x00\x00"))
}

func (l *lab) pendingNamesLocked() []string {
	names := []string{}
	if l.pendingSSH != nil {
		names = append(names, "SSH")
	}
	if l.pendingICMP != nil {
		names = append(names, "ICMP")
	}
	return names
}

func (l *lab) applyLocked() []string {
	names := []string{}
	if l.pendingSSH != nil {
		l.ssh = *l.pendingSSH
		l.pendingSSH = nil
		names = append(names, "SSH")
	}
	if l.pendingICMP != nil {
		l.icmp = *l.pendingICMP
		l.pendingICMP = nil
		names = append(names, "ICMP")
	}
	return names
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "sma8200v-lab",
			Organization: []string{"NullConsole Lab"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "sma8200v-lab"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func main() {
	if mode != "vuln" && mode != "patched" {
		log.Fatalf("MODE must be vuln or patched, got %q", mode)
	}
	cert, err := selfSignedCert()
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatalf("listen %s: %v", listen, err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	srv := &http.Server{
		Handler:           newLab(mode),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("nullconsole-lab mode=%s listen=%s firmware=%s", mode, listen, map[bool]string{true: "12.4.3-04052", false: "12.4.3-03670"}[mode == "patched"])
	if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
