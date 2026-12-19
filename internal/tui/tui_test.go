package tui

import "testing"

func TestLocalAPIBase(t *testing.T) {
	got, err := localAPIBase("0.0.0.0:8080")
	if err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("got %q, err=%v", got, err)
	}
	got, err = localAPIBase("127.0.0.1:8080")
	if err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("got %q, err=%v", got, err)
	}
	if _, err = localAPIBase("192.0.2.10:8080"); err == nil {
		t.Fatal("expected a non-loopback API address to be rejected by TUI")
	}
}
