package store

import (
	"database/sql"
	"fmt"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	_ "github.com/mattn/go-sqlite3"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, e := sql.Open("sqlite3", path+"?_journal_mode=WAL&_foreign_keys=on")
	if e != nil {
		return nil, e
	}
	s := &Store{db}
	_, e = db.Exec(`CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT, group_name TEXT NOT NULL, action TEXT NOT NULL, port INTEGER, protocol TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', rate_limit TEXT NOT NULL DEFAULT ''); CREATE TABLE IF NOT EXISTS defaults(group_name TEXT PRIMARY KEY, action TEXT NOT NULL); INSERT OR IGNORE INTO defaults VALUES ('input','drop'),('output','allow'),('forwarding','allow');`)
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
	if r.Port != nil {
		p = *r.Port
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
