package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	tea "github.com/charmbracelet/bubbletea"
)

type apiStatus struct {
	Loaded    bool   `json:"loaded"`
	Interface string `json:"interface"`
}

type model struct {
	base     string
	client   *http.Client
	rules    []policy.Rule
	defaults policy.Defaults
	status   apiStatus
	selected int
	loading  bool
	formStep int
	form     policy.Rule
	input    string
	adding   bool
	confirm  bool
	err      string
	notice   string
}

type refreshMsg struct {
	rules    []policy.Rule
	defaults policy.Defaults
	status   apiStatus
	err      error
}
type resultMsg struct {
	notice string
	err    error
}

func Run(apiAddr string) error {
	base := strings.TrimRight(apiAddr, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	m := model{base: base, client: &http.Client{Timeout: 4 * time.Second}, loading: true}
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

func (m model) Init() tea.Cmd { return m.refresh() }

func (m model) refresh() tea.Cmd {
	return func() tea.Msg {
		var msg refreshMsg
		if err := m.getJSON("/api/rules", &msg.rules); err != nil {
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
		m.rules, m.defaults, m.status = msg.rules, msg.defaults, msg.status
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
		if m.adding {
			return m, m.updateForm(msg)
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
			if m.selected > 0 {
				m.selected--
			}
		case "down", "j":
			if m.selected < len(m.rules)-1 {
				m.selected++
			}
		case "r":
			m.loading = true
			m.err = ""
			return m, m.refresh()
		case "a":
			m.adding = true
			m.formStep = 0
			m.form = policy.Rule{Group: policy.Input, Action: policy.Allow}
			m.input = ""
			m.err = ""
			m.notice = ""
		case "d":
			if len(m.rules) > 0 {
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
	fmt.Fprintf(&b, "   API: %s\n", m.base)
	fmt.Fprintf(&b, "Defaults: input=%s  output=%s  forwarding=%s\n\n", m.defaults.Input, m.defaults.Output, m.defaults.Forwarding)
	if m.loading {
		b.WriteString("Updating…\n")
	}
	b.WriteString("ID   GROUP       ACTION  PROTOCOL  PORT   SOURCE IP\n")
	b.WriteString("----------------------------------------------------\n")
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
		fmt.Fprintf(&b, "%s%-4d %-11s %-7s %-9s %-6s %s\n", marker, r.ID, r.Group, r.Action, proto, port, src)
	}
	if m.adding {
		labels := []string{"Group [input/output/forwarding]", "Action [allow/drop]", "Port [blank = any]", "Protocol [tcp/udp/blank]", "Source CIDR [blank = any]"}
		fmt.Fprintf(&b, "\nAdd rule (%d/5): %s\n> %s\n", m.formStep+1, labels[m.formStep], m.input)
		b.WriteString("Enter: next/save · Esc: cancel\n")
	} else if m.confirm {
		if len(m.rules) > 0 {
			fmt.Fprintf(&b, "\nDelete rule %d? y = confirm, n/Esc = cancel\n", m.rules[m.selected].ID)
		}
	} else {
		b.WriteString("\n↑/↓ or j/k: select  a: add  d: delete  r: refresh  q: quit\n")
		b.WriteString("i/o/f: toggle input/output/forwarding default (drop ↔ allow)\n")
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
