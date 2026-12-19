package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/xdp"
)

func TestWhitelistRESTCRUD(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := (&Server{Store: db, XDP: xdp.New("lo", "", "", "all")}).Handler()
	req := httptest.NewRequest(http.MethodPost, "/api/whitelist", strings.NewReader(`{"cidr":"192.0.2.129/24","comment":"office"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalTUIHeader, "1")
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("POST status %d: %s", res.Code, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/whitelist", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalTUIHeader, "1")
	res = httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "192.0.2.0/24") {
		t.Fatalf("GET status %d: %s", res.Code, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/whitelist/1", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalTUIHeader, "1")
	res = httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusNoContent {
		t.Fatalf("DELETE status %d: %s", res.Code, res.Body.String())
	}
}
