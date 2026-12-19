package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	tea "github.com/charmbracelet/bubbletea"
)

type apiStatus struct {
	Loaded       bool   `json:"loaded"`
	Interface    string `json:"interface"`
	TCInterfaces string `json:"tc_interfaces"`
}

type model struct {
	base              string
	client            *http.Client
	rules             []policy.Rule
	whitelist         []policy.WhitelistEntry
	viewWhitelist     bool
	addingWhitelist   bool
	confirmWhitelist  bool
	selectedWhitelist int
	defaults          policy.Defaults
	status            apiStatus
	fail2ban          policy.Fail2BanSettings
	bans              []policy.Ban
	editingBan        bool
	unbanMode         bool
	selected          int
	loading           bool
	formStep          int
	form              policy.Rule
	input             string
	adding            bool
	confirm           bool
	err               string
	notice            string
}

type refreshMsg struct {
	rules     []policy.Rule
	whitelist []policy.WhitelistEntry
	defaults  policy.Defaults
	status    apiStatus
	fail2ban  policy.Fail2BanSettings
	bans      []policy.Ban
	err       error
}
type resultMsg struct {
	notice string
	err    error
}

func Run(apiAddr string) error {
	base, err := localAPIBase(apiAddr)
	if err != nil {
		return err
	}
	m := model{base: base, client: &http.Client{Timeout: 4 * time.Second}, loading: true}
	_, err = tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

func localAPIBase(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("api_addr is empty")
	}
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("TUI API scheme must be http or https")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("TUI only connects to the local API; api_addr host %q is not loopback", host)
	}
	if port == "" {
		return "", fmt.Errorf("api_addr must include a port")
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port), nil
}

func (m model) Init() tea.Cmd { return m.refresh() }

func (m model) refresh() tea.Cmd {
	return func() tea.Msg {
		var msg refreshMsg
		if err := m.getJSON("/api/rules", &msg.rules); err != nil {
			msg.err = err
			return msg
		}
		if err := m.getJSON("/api/whitelist", &msg.whitelist); err != nil {
			msg.err = err
			return msg
		}
		if err := m.getJSON("/api/defaults", &msg.defaults); err != nil {
			msg.err = err
			return msg
		}
		if err := m.getJSON("/api/status", &msg.status); err != nil {
			msg.err = err
			return msg
		}
		if err := m.getJSON("/api/fail2ban/settings", &msg.fail2ban); err != nil {
			msg.err = err
			return msg
		}
		if err := m.getJSON("/api/fail2ban/bans", &msg.bans); err != nil {
			msg.err = err
			return msg
		}
		return msg
	}
}

func (m model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case refreshMsg:
		m.loading = false
		if msg.err != nil {
			m.err = msg.err.Error()
			return m, nil
		}
		m.rules, m.whitelist, m.defaults, m.status, m.fail2ban, m.bans = msg.rules, msg.whitelist, msg.defaults, msg.status, msg.fail2ban, msg.bans
		if m.selectedWhitelist >= len(m.whitelist) {
			m.selectedWhitelist = len(m.whitelist) - 1
		}
		if m.selectedWhitelist < 0 {
			m.selectedWhitelist = 0
		}
		if m.selected >= len(m.rules) {
			m.selected = len(m.rules) - 1
		}
		if m.selected < 0 {
			m.selected = 0
		}
		m.err = ""
		return m, nil
	case resultMsg:
		if msg.err != nil {
			m.err = msg.err.Error()
		} else {
			m.err = ""
			m.notice = msg.notice
		}
		m.loading = false
		return m, m.refresh()
	case tea.KeyMsg:
		key := msg.String()
		if m.addingWhitelist {
			return m, m.updateWhitelistForm(msg)
		}
		if m.adding {
			return m, m.updateForm(msg)
		}
		if m.editingBan {
			return m, m.updateBanForm(msg)
		}
		if m.unbanMode {
			return m, m.updateUnbanForm(msg)
		}
		if m.confirm {
			switch key {
			case "y", "Y":
				if len(m.rules) == 0 || m.selected < 0 || m.selected >= len(m.rules) {
					m.confirm = false
					return m, nil
				}
				id := m.rules[m.selected].ID
				m.confirm = false
				m.loading = true
				m.notice = ""
				return m, m.deleteRule(id)
			case "n", "N", "esc":
				m.confirm = false
				m.notice = "Deletion cancelled"
				return m, nil
			}
			return m, nil
		}
		switch key {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "up", "k":
			if m.viewWhitelist {
				if m.selectedWhitelist > 0 {
					m.selectedWhitelist--
				}
			} else if m.selected > 0 {
				m.selected--
			}
		case "down", "j":
			if m.viewWhitelist {
				if m.selectedWhitelist < len(m.whitelist)-1 {
					m.selectedWhitelist++
				}
			} else if m.selected < len(m.rules)-1 {
				m.selected++
			}
		case "r":
			m.loading = true
			m.err = ""
			return m, m.refresh()
		case "u":
			m.unbanMode = true
			m.input = ""
			m.err = ""
		case "b":
			m.editingBan = true
			m.formStep = 0
			m.input = strconv.FormatBool(m.fail2ban.Enabled)
			m.err = ""
			m.notice = ""
		case "a":
			if m.viewWhitelist {
				m.addingWhitelist = true
				m.input = ""
				m.err = ""
				return m, nil
			}
			m.adding = true
			m.formStep = 0
			m.form = policy.Rule{Group: policy.Input, Action: policy.Allow}
			m.input = ""
			m.err = ""
			m.notice = ""
		case "w":
			m.viewWhitelist = !m.viewWhitelist
		case "x":
			if m.viewWhitelist && len(m.whitelist) > 0 && m.selectedWhitelist < len(m.whitelist) {
				id := m.whitelist[m.selectedWhitelist].ID
				m.loading = true
				return m, m.deleteWhitelist(id)
			}
		case "d":
			if !m.viewWhitelist && len(m.rules) > 0 {
				m.confirm = true
				m.notice = ""
			}
		case "i":
			return m, m.toggleDefault(policy.Input, m.defaults.Input)
		case "o":
			return m, m.toggleDefault(policy.Output, m.defaults.Output)
		case "f":
			return m, m.toggleDefault(policy.Forwarding, m.defaults.Forwarding)
		}
	}
	return m, nil
}

func (m *model) updateWhitelistForm(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc":
		m.addingWhitelist = false
		m.input = ""
		return nil
	case "enter":
		cidr := strings.TrimSpace(m.input)
		if cidr == "" {
			m.err = "Enter IPv4 address or CIDR"
			return nil
		}
		m.addingWhitelist = false
		m.loading = true
		m.err = ""
		return func() tea.Msg {
			err := m.postJSON("/api/whitelist", policy.WhitelistEntry{CIDR: cidr})
			return resultMsg{notice: "Whitelist entry added (full bypass)", err: err}
		}
	case "backspace", "ctrl+h":
		if len(m.input) > 0 {
			r := []rune(m.input)
			m.input = string(r[:len(r)-1])
		}
		return nil
	}
	if msg.Type == tea.KeyRunes {
		m.input += string(msg.Runes)
		m.err = ""
	}
	return nil
}

func (m model) deleteWhitelist(id int64) tea.Cmd {
	return func() tea.Msg {
		err := m.request(http.MethodDelete, fmt.Sprintf("/api/whitelist/%d", id), nil, nil)
		return resultMsg{notice: fmt.Sprintf("Whitelist entry %d removed", id), err: err}
	}
}

func (m *model) updateForm(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc":
		m.adding = false
		m.input = ""
		m.notice = "Add cancelled"
		return nil
	case "enter":
		value := strings.TrimSpace(m.input)
		switch m.formStep {
		case 0:
			m.form.Group = policy.Group(strings.ToLower(value))
			if m.form.Group != policy.Input && m.form.Group != policy.Output && m.form.Group != policy.Forwarding {
				m.err = "Group: input, output или forwarding"
				return nil
			}
		case 1:
			m.form.Action = policy.Action(strings.ToLower(value))
			if m.form.Action != policy.Allow && m.form.Action != policy.Drop {
				m.err = "Action: allow или drop"
				return nil
			}
		case 2:
			if value != "" {
				p, e := strconv.Atoi(value)
				if e != nil || p < 1 || p > 65535 {
					m.err = "Port must be 1..65535 or blank"
					return nil
				}
				m.form.Port = &p
			}
		case 3:
			m.form.Protocol = strings.ToLower(value)
			if m.form.Protocol != "" && m.form.Protocol != "tcp" && m.form.Protocol != "udp" {
				m.err = "Protocol: tcp, udp или blank"
				return nil
			}
		case 4:
			m.form.SourceIP = value
		case 5:
			m.form.RateLimit = value
			if err := m.form.Validate(); err != nil {
				m.err = err.Error()
				return nil
			}
			m.adding = false
			m.loading = true
			m.err = ""
			return m.addRule(m.form)
		}
		m.formStep++
		m.input = ""
		m.err = ""
		return nil
	case "backspace", "ctrl+h":
		if len(m.input) > 0 {
			r := []rune(m.input)
			m.input = string(r[:len(r)-1])
		}
		return nil
	}
	if msg.Type == tea.KeyRunes {
		m.input += string(msg.Runes)
		m.err = ""
	}
	return nil
}

func (m *model) updateBanForm(msg tea.KeyMsg) tea.Cmd {
	value := strings.TrimSpace(m.input)
	switch msg.String() {
	case "esc":
		m.editingBan = false
		m.input = ""
		m.notice = "Fail2Ban settings edit cancelled"
		return m.refresh()
	case "enter":
		switch m.formStep {
		case 0:
			v, e := strconv.ParseBool(value)
			if e != nil {
				m.err = "Enabled must be true or false"
				return nil
			}
			m.fail2ban.Enabled = v
			m.input = strconv.Itoa(m.fail2ban.Threshold)
		case 1:
			v, e := strconv.Atoi(value)
			if e != nil {
				m.err = "Threshold must be an integer"
				return nil
			}
			m.fail2ban.Threshold = v
			m.input = strconv.Itoa(m.fail2ban.WindowSeconds)
		case 2:
			v, e := strconv.Atoi(value)
			if e != nil {
				m.err = "Window must be seconds"
				return nil
			}
			m.fail2ban.WindowSeconds = v
			m.input = strconv.Itoa(m.fail2ban.BanSeconds)
		case 3:
			v, e := strconv.Atoi(value)
			if e != nil {
				m.err = "Ban duration must be seconds"
				return nil
			}
			m.fail2ban.BanSeconds = v
			m.input = m.fail2ban.SSHLog
		case 4:
			m.fail2ban.SSHLog = value
			m.input = m.fail2ban.NginxLog
		case 5:
			m.fail2ban.NginxLog = value
			parts := make([]string, len(m.fail2ban.NginxStatuses))
			for i, v := range m.fail2ban.NginxStatuses {
				parts[i] = strconv.Itoa(v)
			}
			m.input = strings.Join(parts, ",")
		case 6:
			statuses := []int{}
			if value != "" {
				for _, part := range strings.Split(value, ",") {
					n, e := strconv.Atoi(strings.TrimSpace(part))
					if e != nil {
						m.err = "HTTP codes must be comma-separated numbers"
						return nil
					}
					statuses = append(statuses, n)
				}
			}
			m.fail2ban.NginxStatuses = statuses
			if err := m.fail2ban.Validate(); err != nil {
				m.err = err.Error()
				return nil
			}
			m.editingBan = false
			m.loading = true
			m.err = ""
			return m.putJSONCmd("/api/fail2ban/settings", m.fail2ban, "Fail2Ban settings saved")
		}
		m.formStep++
		m.err = ""
		return nil
	case "backspace", "ctrl+h":
		if len(m.input) > 0 {
			r := []rune(m.input)
			m.input = string(r[:len(r)-1])
		}
		return nil
	}
	if msg.Type == tea.KeyRunes {
		m.input += string(msg.Runes)
		m.err = ""
	}
	return nil
}

func (m *model) updateUnbanForm(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc":
		m.unbanMode = false
		m.input = ""
		return nil
	case "enter":
		ip := strings.TrimSpace(m.input)
		if ip == "" {
			m.err = "Enter an IPv4 address"
			return nil
		}
		m.unbanMode = false
		m.loading = true
		m.err = ""
		return func() tea.Msg {
			err := m.request(http.MethodDelete, "/api/fail2ban/bans/"+ip, nil, nil)
			return resultMsg{notice: "Ban removed for " + ip, err: err}
		}
	case "backspace", "ctrl+h":
		if len(m.input) > 0 {
			r := []rune(m.input)
			m.input = string(r[:len(r)-1])
		}
		return nil
	}
	if msg.Type == tea.KeyRunes {
		m.input += string(msg.Runes)
		m.err = ""
	}
	return nil
}

func (m model) putJSONCmd(path string, value any, notice string) tea.Cmd {
	return func() tea.Msg {
		b, err := json.Marshal(value)
		if err == nil {
			err = m.request(http.MethodPut, path, bytes.NewReader(b), nil)
		}
		return resultMsg{notice: notice, err: err}
	}
}

func (m model) addRule(rule policy.Rule) tea.Cmd {
	return func() tea.Msg {
		err := m.postJSON("/api/rules", rule)
		return resultMsg{notice: "Rule added", err: err}
	}
}
func (m model) deleteRule(id int64) tea.Cmd {
	return func() tea.Msg {
		err := m.request(http.MethodDelete, fmt.Sprintf("/api/rules/%d", id), nil, nil)
		return resultMsg{notice: fmt.Sprintf("Rule %d deleted", id), err: err}
	}
}
func (m model) toggleDefault(group policy.Group, current policy.Action) tea.Cmd {
	next := policy.Drop
	if current == policy.Drop {
		next = policy.Allow
	}
	body := struct {
		Action policy.Action `json:"action"`
	}{next}
	return func() tea.Msg {
		err := m.postJSON("/api/defaults/"+string(group), body)
		return resultMsg{notice: fmt.Sprintf("%s default set to %s", group, next), err: err}
	}
}

func (m model) getJSON(path string, out any) error { return m.request(http.MethodGet, path, nil, out) }
func (m model) postJSON(path string, in any) error {
	b, e := json.Marshal(in)
	if e != nil {
		return e
	}
	return m.request(http.MethodPost, path, bytes.NewReader(b), nil)
}
func (m model) request(method, path string, body io.Reader, out any) error {
	req, err := http.NewRequest(method, m.base+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-ServLab-Local-TUI", "1")
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (m model) View() string {
	var b strings.Builder
	b.WriteString("ServLab Firewall — terminal UI\n")
	if m.status.Loaded {
		fmt.Fprintf(&b, "XDP: LOADED on %s", m.status.Interface)
	} else {
		fmt.Fprintf(&b, "XDP: NOT LOADED (interface %s)", m.status.Interface)
	}
	fmt.Fprintf(&b, "\nTC egress: %s\nAPI: %s\n", m.status.TCInterfaces, m.base)
	fmt.Fprintf(&b, "Defaults: input=%s  output=%s  forwarding=%s\n", m.defaults.Input, m.defaults.Output, m.defaults.Forwarding)
	f2bState := "OFF"
	if m.fail2ban.Enabled {
		f2bState = "ON"
	}
	fmt.Fprintf(&b, "Fail2Ban: %s · %d events / %ds → ban %ds · SSH + Nginx · active bans: %d\n\n", f2bState, m.fail2ban.Threshold, m.fail2ban.WindowSeconds, m.fail2ban.BanSeconds, len(m.bans))
	if m.loading {
		b.WriteString("Updating…\n")
	}
	if m.viewWhitelist {
		b.WriteString("WHITELIST — FULL BYPASS (sources bypass bans and all firewall groups)\n")
		if len(m.whitelist) == 0 {
			b.WriteString("(no whitelist entries)\n")
		}
		for i, e := range m.whitelist {
			marker := "  "
			if i == m.selectedWhitelist {
				marker = "> "
			}
			fmt.Fprintf(&b, "%s%-20s %s\n", marker, e.CIDR, e.Comment)
		}
	} else {
		b.WriteString("ID   GROUP       ACTION  PROTOCOL  PORT   SOURCE IP          RATE\n")
		b.WriteString("------------------------------------------------------------------\n")
		if len(m.rules) == 0 {
			b.WriteString("(no rules)\n")
		}
		for i, r := range m.rules {
			marker := "  "
			if i == m.selected {
				marker = "> "
			}
			proto := r.Protocol
			if proto == "" {
				proto = "*"
			}
			port := "*"
			if r.Port != nil {
				port = strconv.Itoa(*r.Port)
			}
			src := r.SourceIP
			if src == "" {
				src = "*"
			}
			rate := r.RateLimit
			if rate == "" {
				rate = "-"
			}
			fmt.Fprintf(&b, "%s%-4d %-11s %-7s %-9s %-6s %-18s %s\n", marker, r.ID, r.Group, r.Action, proto, port, src, rate)
		}
	}
	if len(m.bans) > 0 && !m.viewWhitelist {
		b.WriteString("\nACTIVE BANS\n")
		limit := len(m.bans)
		if limit > 5 {
			limit = 5
		}
		for _, ban := range m.bans[:limit] {
			fmt.Fprintf(&b, "  %-16s until %s (%s: %s)\n", ban.IP, ban.ExpiresAt.Local().Format("15:04:05"), ban.Source, ban.Reason)
		}
		if len(m.bans) > limit {
			fmt.Fprintf(&b, "  … and %d more\n", len(m.bans)-limit)
		}
	}
	if m.addingWhitelist {
		fmt.Fprintf(&b, "\nAdd whitelist IPv4/CIDR (FULL BYPASS)\n> %s\nEnter: save · Esc: cancel\n", m.input)
	} else if m.adding {
		labels := []string{"Group [input/output/forwarding]", "Action [allow/drop]", "Port [blank = any]", "Protocol [tcp/udp/blank]", "Source CIDR [blank = any]", "Rate limit [e.g. 10/min; allow rules only]"}
		fmt.Fprintf(&b, "\nAdd rule (%d/6): %s\n> %s\n", m.formStep+1, labels[m.formStep], m.input)
		b.WriteString("Enter: next/save · Esc: cancel\n")
	} else if m.editingBan {
		labels := []string{"Enabled [true/false]", "Threshold [events]", "Window [seconds]", "Ban duration [seconds]", "SSH auth.log path [blank disables SSH]", "Nginx access.log path [blank disables Nginx]", "Nginx failure status codes [comma-separated, e.g. 401,403]"}
		fmt.Fprintf(&b, "\nFail2Ban settings (%d/7): %s\n> %s\n", m.formStep+1, labels[m.formStep], m.input)
		b.WriteString("Enter: next/save · Esc: cancel\n")
	} else if m.unbanMode {
		fmt.Fprintf(&b, "\nUnban IPv4 address\n> %s\nEnter: submit · Esc: cancel\n", m.input)
	} else if m.confirm {
		if len(m.rules) > 0 {
			fmt.Fprintf(&b, "\nDelete rule %d? y = confirm, n/Esc = cancel\n", m.rules[m.selected].ID)
		}
	} else {
		b.WriteString("\n↑/↓ or j/k: select  a: add  d: delete  r: refresh  q: quit\n")
		b.WriteString("i/o/f: group defaults · b: Fail2Ban settings · u: unban IPv4\n")
	}
	if m.err != "" {
		fmt.Fprintf(&b, "\nERROR: %s\n", m.err)
	}
	if m.notice != "" {
		fmt.Fprintf(&b, "%s\n", m.notice)
	}
	b.WriteString("\n")
	return b.String()
}
