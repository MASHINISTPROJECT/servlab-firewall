package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/xdp"
	"net/http"
	"strconv"
	"strings"
)

type Server struct {
	Store *store.Store
	XDP   *xdp.Manager
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rules", s.rules)
	mux.HandleFunc("/api/rules/", s.rule)
	mux.HandleFunc("/api/status", s.status)
	mux.HandleFunc("/api/defaults", s.defaultsAll)
	mux.HandleFunc("/api/defaults/", s.defaults)
	return mux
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
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	jsonOut(w, 200, map[string]any{"loaded": s.XDP.Loaded(), "interface": s.XDP.Interface()})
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
func jsonOut(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	jsonOut(w, status, map[string]string{"error": msg})
}
