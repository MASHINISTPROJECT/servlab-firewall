package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	_ "github.com/mattn/go-sqlite3"
	"net/netip"
	"time"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, e := sql.Open("sqlite3", path+"?_journal_mode=WAL&_foreign_keys=on")
	if e != nil {
		return nil, e
	}
	s := &Store{db}
	_, e = db.Exec(`CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT, group_name TEXT NOT NULL, action TEXT NOT NULL, port INTEGER, protocol TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', rate_limit TEXT NOT NULL DEFAULT ''); CREATE TABLE IF NOT EXISTS defaults(group_name TEXT PRIMARY KEY, action TEXT NOT NULL); INSERT OR IGNORE INTO defaults VALUES ('input','drop'),('output','allow'),('forwarding','allow'); CREATE TABLE IF NOT EXISTS fail2ban_settings(id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL, threshold INTEGER NOT NULL, window_seconds INTEGER NOT NULL, ban_seconds INTEGER NOT NULL, ssh_log TEXT NOT NULL, nginx_log TEXT NOT NULL, nginx_statuses TEXT NOT NULL); INSERT OR IGNORE INTO fail2ban_settings VALUES (1,1,5,600,3600,'/var/log/auth.log','/var/log/nginx/access.log','[401,403]'); CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, expires_ns INTEGER NOT NULL, source TEXT NOT NULL, reason TEXT NOT NULL); CREATE TABLE IF NOT EXISTS whitelist_entries(id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL UNIQUE, comment TEXT NOT NULL DEFAULT '');`)
	if e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) List() ([]policy.Rule, error) {
	rows, e := s.db.Query(`SELECT id,group_name,action,port,protocol,source_ip,rate_limit FROM rules ORDER BY id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []policy.Rule{}
	for rows.Next() {
		var r policy.Rule
		var port sql.NullInt64
		if e = rows.Scan(&r.ID, &r.Group, &r.Action, &port, &r.Protocol, &r.SourceIP, &r.RateLimit); e != nil {
			return nil, e
		}
		if port.Valid {
			v := int(port.Int64)
			r.Port = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (s *Store) Add(r policy.Rule) (policy.Rule, error) {
	var p any
	portKey := 0
	if r.Port != nil {
		p = *r.Port
		portKey = *r.Port
	}
	var duplicate int
	var checkErr error
	if r.Port != nil || r.Protocol != "" {
		checkErr = s.db.QueryRow(`SELECT 1 FROM rules WHERE group_name=? AND protocol=? AND COALESCE(port,0)=? LIMIT 1`, r.Group, r.Protocol, portKey).Scan(&duplicate)
	} else if r.SourceIP != "" {
		checkErr = s.db.QueryRow(`SELECT 1 FROM rules WHERE group_name=? AND source_ip=? AND port IS NULL AND protocol='' LIMIT 1`, r.Group, r.SourceIP).Scan(&duplicate)
	} else {
		checkErr = s.db.QueryRow(`SELECT 1 FROM rules WHERE group_name=? AND source_ip='' AND port IS NULL AND protocol='' LIMIT 1`, r.Group).Scan(&duplicate)
	}
	if checkErr == nil {
		return r, fmt.Errorf("a rule with this selector already exists")
	}
	if checkErr != sql.ErrNoRows {
		return r, checkErr
	}
	res, e := s.db.Exec(`INSERT INTO rules(group_name,action,port,protocol,source_ip,rate_limit) VALUES(?,?,?,?,?,?)`, r.Group, r.Action, p, r.Protocol, r.SourceIP, r.RateLimit)
	if e != nil {
		return r, e
	}
	r.ID, _ = res.LastInsertId()
	return r, nil
}
func (s *Store) Delete(id int64) error {
	res, e := s.db.Exec(`DELETE FROM rules WHERE id=?`, id)
	if e != nil {
		return e
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
func (s *Store) Defaults() (policy.Defaults, error) {
	var d policy.Defaults
	rows, e := s.db.Query(`SELECT group_name,action FROM defaults`)
	if e != nil {
		return d, e
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		var a policy.Action
		if e = rows.Scan(&g, &a); e != nil {
			return d, e
		}
		switch policy.Group(g) {
		case policy.Input:
			d.Input = a
		case policy.Output:
			d.Output = a
		case policy.Forwarding:
			d.Forwarding = a
		}
	}
	return d, rows.Err()
}
func (s *Store) SetDefault(g policy.Group, a policy.Action) error {
	if a != policy.Allow && a != policy.Drop {
		return fmt.Errorf("invalid action")
	}
	_, e := s.db.Exec(`INSERT INTO defaults(group_name,action) VALUES(?,?) ON CONFLICT(group_name) DO UPDATE SET action=excluded.action`, g, a)
	return e
}

func (s *Store) Fail2BanSettings() (policy.Fail2BanSettings, error) {
	v := policy.Fail2BanSettings{}
	var enabled int
	var raw string
	err := s.db.QueryRow(`SELECT enabled,threshold,window_seconds,ban_seconds,ssh_log,nginx_log,nginx_statuses FROM fail2ban_settings WHERE id=1`).Scan(&enabled, &v.Threshold, &v.WindowSeconds, &v.BanSeconds, &v.SSHLog, &v.NginxLog, &raw)
	if err != nil {
		return v, err
	}
	v.Enabled = enabled != 0
	if err = json.Unmarshal([]byte(raw), &v.NginxStatuses); err != nil {
		return v, err
	}
	return v, nil
}
func (s *Store) SetFail2BanSettings(v policy.Fail2BanSettings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(v.NginxStatuses)
	if err != nil {
		return err
	}
	enabled := 0
	if v.Enabled {
		enabled = 1
	}
	_, err = s.db.Exec(`INSERT INTO fail2ban_settings(id,enabled,threshold,window_seconds,ban_seconds,ssh_log,nginx_log,nginx_statuses) VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,threshold=excluded.threshold,window_seconds=excluded.window_seconds,ban_seconds=excluded.ban_seconds,ssh_log=excluded.ssh_log,nginx_log=excluded.nginx_log,nginx_statuses=excluded.nginx_statuses`, enabled, v.Threshold, v.WindowSeconds, v.BanSeconds, v.SSHLog, v.NginxLog, string(raw))
	return err
}
func (s *Store) SaveBan(b policy.Ban) error {
	ip, err := netip.ParseAddr(b.IP)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("ban IP must be IPv4")
	}
	_, err = s.db.Exec(`INSERT INTO bans(ip,expires_ns,source,reason) VALUES(?,?,?,?) ON CONFLICT(ip) DO UPDATE SET expires_ns=excluded.expires_ns,source=excluded.source,reason=excluded.reason`, b.IP, b.ExpiresAt.UnixNano(), b.Source, b.Reason)
	return err
}
func (s *Store) ActiveBans(now time.Time) ([]policy.Ban, error) {
	rows, err := s.db.Query(`SELECT ip,expires_ns,source,reason FROM bans WHERE expires_ns>? ORDER BY expires_ns`, now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Ban{}
	for rows.Next() {
		var b policy.Ban
		var ns int64
		if err = rows.Scan(&b.IP, &ns, &b.Source, &b.Reason); err != nil {
			return nil, err
		}
		b.ExpiresAt = time.Unix(0, ns)
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *Store) DeleteBan(ip string) error {
	_, err := s.db.Exec(`DELETE FROM bans WHERE ip=?`, ip)
	return err
}
func (s *Store) PurgeExpiredBans(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM bans WHERE expires_ns<=?`, now.UnixNano())
	return err
}

func (s *Store) ListWhitelist() ([]policy.WhitelistEntry, error) {
	rows, err := s.db.Query(`SELECT id,cidr,comment FROM whitelist_entries ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.WhitelistEntry{}
	for rows.Next() {
		var v policy.WhitelistEntry
		if err = rows.Scan(&v.ID, &v.CIDR, &v.Comment); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) AddWhitelist(v policy.WhitelistEntry) (policy.WhitelistEntry, error) {
	var err error
	v, err = v.Normalize()
	if err != nil {
		return v, err
	}
	res, err := s.db.Exec(`INSERT INTO whitelist_entries(cidr,comment) VALUES(?,?)`, v.CIDR, v.Comment)
	if err != nil {
		return v, err
	}
	v.ID, err = res.LastInsertId()
	return v, err
}
func (s *Store) DeleteWhitelist(id int64) error {
	res, err := s.db.Exec(`DELETE FROM whitelist_entries WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
func (s *Store) IsWhitelisted(addr netip.Addr) (bool, error) {
	if !addr.IsValid() || !addr.Is4() {
		return false, nil
	}
	entries, err := s.ListWhitelist()
	if err != nil {
		return false, err
	}
	addr = addr.Unmap()
	for _, v := range entries {
		p, e := netip.ParsePrefix(v.CIDR)
		if e == nil && p.Contains(addr) {
			return true, nil
		}
	}
	return false, nil
}
