package fail2ban

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
)

type BanSink interface {
	BanIP(netip.Addr, time.Time) error
	UnbanIP(netip.Addr) error
}
type Engine struct {
	store              *store.Store
	sink               BanSink
	mu                 sync.RWMutex
	active             map[string]policy.Ban
	failures           map[string][]time.Time
	sshTail, nginxTail *tailer
}

func New(s *store.Store, sink BanSink) *Engine {
	return &Engine{store: s, sink: sink, active: map[string]policy.Ban{}, failures: map[string][]time.Time{}}
}
func (e *Engine) Start(ctx context.Context) error {
	bans, err := e.store.ActiveBans(time.Now())
	if err != nil {
		return err
	}
	for _, b := range bans {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil {
			continue
		}
		if err = e.sink.BanIP(ip, b.ExpiresAt); err != nil {
			return err
		}
		e.active[b.IP] = b
	}
	go e.loop(ctx)
	return nil
}
func (e *Engine) Bans() []policy.Ban {
	v, err := e.store.ActiveBans(time.Now())
	if err != nil {
		return []policy.Ban{}
	}
	return v
}
func (e *Engine) loop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			e.closeTails()
			return
		case <-t.C:
			e.tick()
		}
	}
}
func (e *Engine) tick() {
	settings, err := e.store.Fail2BanSettings()
	if err != nil {
		return
	}
	if e.sshTail == nil || e.sshTail.path != settings.SSHLog {
		if e.sshTail != nil {
			e.sshTail.close()
		}
		e.sshTail = newTailer(settings.SSHLog)
	}
	if e.nginxTail == nil || e.nginxTail.path != settings.NginxLog {
		if e.nginxTail != nil {
			e.nginxTail.close()
		}
		e.nginxTail = newTailer(settings.NginxLog)
	}
	if settings.Enabled {
		if lines, err := e.sshTail.readLines(); err == nil {
			for _, line := range lines {
				if ip, ok := sshFailureIP(line); ok {
					e.record(ip, "ssh", "failed SSH authentication", settings)
				}
			}
		}
		statuses := map[int]bool{}
		for _, v := range settings.NginxStatuses {
			statuses[v] = true
		}
		if lines, err := e.nginxTail.readLines(); err == nil {
			for _, line := range lines {
				if ip, status, ok := nginxFailure(line); ok && statuses[status] {
					e.record(ip, "nginx", fmt.Sprintf("HTTP %d", status), settings)
				}
			}
		}
	}
	e.expire()
}
func (e *Engine) record(ip netip.Addr, source, reason string, s policy.Fail2BanSettings) {
	ip = ip.Unmap()
	if trusted, err := e.store.IsWhitelisted(ip); err != nil || trusted {
		return
	}
	if !ip.Is4() {
		return
	}
	key := ip.String()
	now := time.Now()
	e.mu.Lock()
	if b, ok := e.active[key]; ok && b.ExpiresAt.After(now) {
		e.mu.Unlock()
		return
	}
	cut := now.Add(-time.Duration(s.WindowSeconds) * time.Second)
	xs := e.failures[key][:0]
	for _, ts := range e.failures[key] {
		if ts.After(cut) {
			xs = append(xs, ts)
		}
	}
	xs = append(xs, now)
	e.failures[key] = xs
	shouldBan := len(xs) >= s.Threshold
	e.mu.Unlock()
	if shouldBan {
		until := now.Add(time.Duration(s.BanSeconds) * time.Second)
		b := policy.Ban{IP: key, ExpiresAt: until, Source: source, Reason: fmt.Sprintf("%s: %d events in %ds", reason, s.Threshold, s.WindowSeconds)}
		if e.sink.BanIP(ip, until) == nil {
			if e.store.SaveBan(b) == nil {
				e.mu.Lock()
				e.active[key] = b
				delete(e.failures, key)
				e.mu.Unlock()
			}
		}
	}
}
func (e *Engine) expire() {
	now := time.Now()
	e.mu.Lock()
	expired := []string{}
	for ip, b := range e.active {
		if !b.ExpiresAt.After(now) {
			expired = append(expired, ip)
			delete(e.active, ip)
		}
	}
	for ip, xs := range e.failures {
		keep := xs[:0]
		for _, t := range xs {
			if now.Sub(t) < 24*time.Hour {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(e.failures, ip)
		} else {
			e.failures[ip] = keep
		}
	}
	e.mu.Unlock()
	for _, raw := range expired {
		ip, err := netip.ParseAddr(raw)
		if err == nil {
			_ = e.sink.UnbanIP(ip)
		}
		_ = e.store.DeleteBan(raw)
	}
	_ = e.store.PurgeExpiredBans(now)
}
func (e *Engine) closeTails() {
	if e.sshTail != nil {
		e.sshTail.close()
	}
	if e.nginxTail != nil {
		e.nginxTail.close()
	}
}

var sshPatterns = []*regexp.Regexp{
	regexp.MustCompile(`Failed password for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+) port `),
	regexp.MustCompile(`Invalid user \S+ from ([0-9a-fA-F:.]+)`),
	regexp.MustCompile(`authentication failure;.*rhost=([0-9a-fA-F:.]+)`),
}
var nginxPattern = regexp.MustCompile(`^([0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^]]+\]\s+"[^"]*"\s+(\d{3})\b`)

func sshFailureIP(line string) (netip.Addr, bool) {
	for _, re := range sshPatterns {
		if m := re.FindStringSubmatch(line); len(m) > 1 {
			ip, err := netip.ParseAddr(strings.Trim(m[1], "[]"))
			if err == nil {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}
func nginxFailure(line string) (netip.Addr, int, bool) {
	m := nginxPattern.FindStringSubmatch(line)
	if len(m) != 3 {
		return netip.Addr{}, 0, false
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		return netip.Addr{}, 0, false
	}
	status, err := strconv.Atoi(m[2])
	return ip, status, err == nil
}

type tailer struct {
	path        string
	file        *os.File
	info        os.FileInfo
	offset      int64
	initialized bool
	partial     string
}

func newTailer(path string) *tailer { return &tailer{path: path} }
func (t *tailer) close() {
	if t.file != nil {
		_ = t.file.Close()
		t.file = nil
	}
}
func (t *tailer) readLines() ([]string, error) {
	if strings.TrimSpace(t.path) == "" {
		return nil, nil
	}
	info, err := os.Stat(t.path)
	if err != nil {
		return nil, err
	}
	if t.file == nil || t.info == nil || !os.SameFile(info, t.info) {
		t.close()
		t.file, err = os.Open(t.path)
		if err != nil {
			return nil, err
		}
		t.info = info
		if !t.initialized {
			t.offset = info.Size()
			t.initialized = true
		} else {
			t.offset = 0
			t.partial = ""
		}
	}
	if info.Size() < t.offset {
		t.offset = 0
		t.partial = ""
	}
	const maxRead = 1 << 20
	buf := make([]byte, maxRead)
	n, err := t.file.ReadAt(buf, t.offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	t.offset += int64(n)
	if n == 0 {
		return nil, nil
	}
	text := t.partial + string(buf[:n])
	parts := strings.Split(text, "\n")
	t.partial = parts[len(parts)-1]
	lines := make([]string, 0, len(parts)-1)
	for _, line := range parts[:len(parts)-1] {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	// Guard against a malformed unbroken line growing without bound.
	if len(t.partial) > 64*1024 {
		t.partial = ""
	}
	return lines, nil
}

func (e *Engine) Unban(raw string) error {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("invalid IPv4 address")
	}
	if err = e.sink.UnbanIP(ip); err != nil {
		return err
	}
	e.mu.Lock()
	delete(e.active, raw)
	delete(e.failures, raw)
	e.mu.Unlock()
	return e.store.DeleteBan(raw)
}
