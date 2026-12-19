package api

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/fail2ban"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/xdp"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const LocalTUIHeader = "X-ServLab-Local-TUI"

type Server struct {
	Store     *store.Store
	XDP       *xdp.Manager
	Fail2Ban  *fail2ban.Engine
	AuthToken string
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rules", s.rules)
	mux.HandleFunc("/api/rules/", s.rule)
	mux.HandleFunc("/api/whitelist", s.whitelist)
	mux.HandleFunc("/api/whitelist/", s.whitelistEntry)
	mux.HandleFunc("/api/status", s.status)
	mux.HandleFunc("/api/defaults", s.defaultsAll)
	mux.HandleFunc("/api/defaults/", s.defaults)
	mux.HandleFunc("/api/fail2ban/settings", s.fail2banSettings)
	mux.HandleFunc("/api/fail2ban/bans", s.fail2banBans)
	mux.HandleFunc("/api/fail2ban/bans/", s.fail2banBan)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLocalRequest(r) && r.Header.Get(LocalTUIHeader) == "1" {
			mux.ServeHTTP(w, r)
			return
		}
		provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if s.AuthToken == "" || len(provided) != len(s.AuthToken) || subtle.ConstantTimeCompare([]byte(provided), []byte(s.AuthToken)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, http.StatusUnauthorized, "missing or invalid API token")
			return
		}
		mux.ServeHTTP(w, r)
	})
}
func isLocalRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
func (s *Server) rules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		v, e := s.Store.List()
		if e != nil {
			fail(w, 500, e.Error())
			return
		}
		jsonOut(w, 200, v)
	case http.MethodPost:
		var v policy.Rule
		if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&v); e != nil {
			fail(w, 400, e.Error())
			return
		}
		if e := v.Validate(); e != nil {
			fail(w, 400, e.Error())
			return
		}
		v, e := s.Store.Add(v)
		if e == nil {
			e = s.XDP.Sync(s.Store)
		}
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
		jsonOut(w, 201, v)
	default:
		w.WriteHeader(405)
	}
}
func (s *Server) rule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(405)
		return
	}
	raw := strings.TrimPrefix(r.URL.Path, "/api/rules/")
	id, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || id < 1 {
		fail(w, 400, "invalid id")
		return
	}
	e = s.Store.Delete(id)
	if errors.Is(e, sql.ErrNoRows) {
		fail(w, 404, "rule not found")
		return
	}
	if e != nil {
		fail(w, 500, e.Error())
		return
	}
	if e = s.XDP.Sync(s.Store); e != nil {
		fail(w, 500, e.Error())
		return
	}
	w.WriteHeader(204)
}
func (s *Server) whitelist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		v, err := s.Store.ListWhitelist()
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		jsonOut(w, 200, v)
	case http.MethodPost:
		var v policy.WhitelistEntry
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&v); err != nil {
			fail(w, 400, err.Error())
			return
		}
		v, err := s.Store.AddWhitelist(v)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if err = s.XDP.Sync(s.Store); err != nil {
			fail(w, 500, err.Error())
			return
		}
		jsonOut(w, 201, v)
	default:
		w.WriteHeader(405)
	}
}
func (s *Server) whitelistEntry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(405)
		return
	}
	raw := strings.TrimPrefix(r.URL.Path, "/api/whitelist/")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 1 {
		fail(w, 400, "invalid whitelist id")
		return
	}
	if err = s.Store.DeleteWhitelist(id); errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "whitelist entry not found")
		return
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = s.XDP.Sync(s.Store); err != nil {
		fail(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	jsonOut(w, 200, map[string]any{"loaded": s.XDP.Loaded(), "interface": s.XDP.Interface(), "tc_interfaces": s.XDP.TCInterfaces()})
}
func (s *Server) defaultsAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d, err := s.Store.Defaults()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOut(w, http.StatusOK, d)
}

func (s *Server) defaults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	g := policy.Group(strings.TrimPrefix(r.URL.Path, "/api/defaults/"))
	if g != policy.Input && g != policy.Output && g != policy.Forwarding {
		fail(w, 400, "invalid group")
		return
	}
	var v struct {
		Action policy.Action `json:"action"`
	}
	if e := json.NewDecoder(r.Body).Decode(&v); e != nil {
		fail(w, 400, e.Error())
		return
	}
	if e := s.Store.SetDefault(g, v.Action); e != nil {
		fail(w, 400, e.Error())
		return
	}
	if e := s.XDP.Sync(s.Store); e != nil {
		fail(w, 500, e.Error())
		return
	}
	jsonOut(w, 200, map[string]string{"group": string(g), "action": string(v.Action)})
}
func (s *Server) fail2banSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		v, err := s.Store.Fail2BanSettings()
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		jsonOut(w, 200, v)
	case http.MethodPut:
		var v policy.Fail2BanSettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&v); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if err := s.Store.SetFail2BanSettings(v); err != nil {
			fail(w, 400, err.Error())
			return
		}
		jsonOut(w, 200, v)
	default:
		w.WriteHeader(405)
	}
}
func (s *Server) fail2banBans(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	if s.Fail2Ban == nil {
		fail(w, 503, "Fail2Ban engine is not running")
		return
	}
	jsonOut(w, 200, s.Fail2Ban.Bans())
}
func (s *Server) fail2banBan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(405)
		return
	}
	if s.Fail2Ban == nil {
		fail(w, 503, "Fail2Ban engine is not running")
		return
	}
	ip := strings.TrimPrefix(r.URL.Path, "/api/fail2ban/bans/")
	if ip == "" || strings.Contains(ip, "/") {
		fail(w, 400, "invalid IP")
		return
	}
	if err := s.Fail2Ban.Unban(ip); err != nil {
		fail(w, 400, err.Error())
		return
	}
	w.WriteHeader(204)
}

func jsonOut(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	jsonOut(w, status, map[string]string{"error": msg})
}
