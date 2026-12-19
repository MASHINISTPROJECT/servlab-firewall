package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/api"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/config"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/fail2ban"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/tui"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/xdp"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func Run(args []string) error {
	cfgPath := "./config.yaml"
	if len(args) > 1 && args[0] == "--config" {
		cfgPath = args[1]
		args = args[2:]
	}
	cfg, e := config.Load(cfgPath)
	if e != nil {
		return e
	}
	if len(args) == 0 {
		return usage()
	}
	if args[0] == "tui" {
		return tui.Run(cfg.APIAddr)
	}
	db, e := store.Open(cfg.Database)
	if e != nil {
		return e
	}
	defer db.Close()
	mgr := xdp.New(cfg.Interface, cfg.BPFObject, cfg.BPFFSPath, cfg.TCInterfaces)
	switch args[0] {
	case "serve":
		apiToken := strings.TrimSpace(os.Getenv("API_TOKEN"))
		if apiToken == "" {
			return fmt.Errorf("API_TOKEN is required for serve; export it in the process environment (no .env file is read)")
		}
		if e = mgr.Start(db); e != nil {
			return e
		}
		defer mgr.Stop()
		f2b := fail2ban.New(db, mgr)
		f2bCtx, cancelF2B := context.WithCancel(context.Background())
		defer cancelF2B()
		if e = f2b.Start(f2bCtx); e != nil {
			return e
		}
		if e = writePID(cfg.PIDFile); e != nil {
			return e
		}
		defer os.Remove(cfg.PIDFile)
		srv := &http.Server{Addr: cfg.APIAddr, Handler: (&api.Server{Store: db, XDP: mgr, Fail2Ban: f2b, AuthToken: apiToken}).Handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			fmt.Printf("ServLab Firewall API on %s; XDP attached to %s\n", cfg.APIAddr, cfg.Interface)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	case "start":
		if e = mgr.Start(db); e != nil {
			return e
		}
		f2b := fail2ban.New(db, mgr)
		f2bCtx, cancelF2B := context.WithCancel(context.Background())
		defer cancelF2B()
		if e = f2b.Start(f2bCtx); e != nil {
			_ = mgr.Stop()
			return e
		}
		if e = writePID(cfg.PIDFile); e != nil {
			_ = mgr.Stop()
			return e
		}
		defer os.Remove(cfg.PIDFile)
		fmt.Printf("XDP attached to %s; foreground mode (Ctrl-C or `stop` to stop)\n", cfg.Interface)
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		return mgr.Stop()
	case "stop":
		b, err := os.ReadFile(cfg.PIDFile)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("PID file %q not found: firewall may not be running, or it was started with a different --config; check pid_file in that config", cfg.PIDFile)
			}
			return fmt.Errorf("read PID file %s: %w", cfg.PIDFile, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid < 1 {
			return fmt.Errorf("invalid PID file %s", cfg.PIDFile)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		if err = proc.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		fmt.Printf("sent SIGTERM to firewall process %d\n", pid)
		return nil
	case "list":
		rules, e := db.List()
		if e != nil {
			return e
		}
		out, _ := json.MarshalIndent(rules, "", "  ")
		fmt.Println(string(out))
		return nil
	case "add":
		fs := flag.NewFlagSet("add", flag.ContinueOnError)
		group := fs.String("group", "input", "input|output|forwarding")
		action := fs.String("action", "drop", "allow|drop")
		port := fs.Int("port", 0, "destination port")
		proto := fs.String("protocol", "", "tcp|udp")
		src := fs.String("source-ip", "", "IPv4 CIDR")
		rate := fs.String("rate-limit", "", "for example 10/min")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		r := policy.Rule{Group: policy.Group(*group), Action: policy.Action(*action), Protocol: *proto, SourceIP: *src, RateLimit: *rate}
		if *port != 0 {
			r.Port = port
		}
		if e = r.Validate(); e != nil {
			return e
		}
		r, e = db.Add(r)
		if e != nil {
			return e
		}
		if mgr.Loaded() {
			if e = mgr.Sync(db); e != nil {
				return e
			}
		}
		fmt.Printf("added rule %d\n", r.ID)
		return nil
	case "del":
		if len(args) < 2 {
			return fmt.Errorf("usage: firewall del <id>")
		}
		id, e := strconv.ParseInt(args[1], 10, 64)
		if e != nil {
			return e
		}
		if e = db.Delete(id); e != nil {
			return e
		}
		fmt.Printf("deleted rule %d (restart/reload attached daemon to sync)\n", id)
		return nil
	case "help":
		return usage()
	default:
		if strings.HasPrefix(args[0], "-") {
			return usage()
		}
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func writePID(path string) error {
	if path == "" {
		return fmt.Errorf("pid_file must be set in config")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create PID directory: %w", err)
	}
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
}

func usage() error {
	fmt.Println(`ServLab Firewall
Usage: firewall [--config config.yaml] <command>
Commands:
  serve        attach XDP and run REST API until SIGINT/SIGTERM
  tui          open interactive terminal UI (requires the API to be running)
  start        attach XDP in foreground
  stop         send SIGTERM to the PID in pid_file
  add          add --group input --port 22 --protocol tcp --action allow
  list         list SQLite rules
  del <id>     delete a rule`)
	return nil
}
