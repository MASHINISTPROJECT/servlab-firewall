package api

import (
	"net/http/httptest"
	"testing"
)

func TestAuthProtectsRemoteRequestsButAllowsLocalTUI(t *testing.T) {
	h := (&Server{AuthToken: "secret"}).Handler()
	remote := httptest.NewRequest("GET", "http://firewall/api/anything", nil)
	remote.RemoteAddr = "192.0.2.50:1234"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, remote)
	if rw.Code != 401 {
		t.Fatalf("unauthenticated remote status=%d, want 401", rw.Code)
	}
	remoteTUI := httptest.NewRequest("GET", "http://firewall/api/anything", nil)
	remoteTUI.RemoteAddr = "192.0.2.50:1234"
	remoteTUI.Header.Set(LocalTUIHeader, "1")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, remoteTUI)
	if rw.Code != 401 {
		t.Fatalf("remote TUI marker status=%d, want 401", rw.Code)
	}
	localTUI := httptest.NewRequest("GET", "http://firewall/api/anything", nil)
	localTUI.RemoteAddr = "127.0.0.1:1234"
	localTUI.Header.Set(LocalTUIHeader, "1")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, localTUI)
	if rw.Code != 404 {
		t.Fatalf("local TUI request status=%d, want mux 404", rw.Code)
	}
	authorized := httptest.NewRequest("GET", "http://firewall/api/anything", nil)
	authorized.RemoteAddr = "192.0.2.50:1234"
	authorized.Header.Set("Authorization", "Bearer secret")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, authorized)
	if rw.Code != 404 {
		t.Fatalf("authorized request status=%d, want mux 404", rw.Code)
	}
}
