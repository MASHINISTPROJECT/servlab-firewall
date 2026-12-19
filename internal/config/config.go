package config

import (
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Interface    string `yaml:"interface"`
	APIAddr      string `yaml:"api_addr"`
	Database     string `yaml:"database"`
	BPFObject    string `yaml:"bpf_object"`
	BPFFSPath    string `yaml:"bpffs_path"`
	PIDFile      string `yaml:"pid_file"`
	TCInterfaces string `yaml:"tc_interfaces"`
}

func Load(path string) (Config, error) {
	c := Config{Interface: "eth0", APIAddr: "127.0.0.1:8080", Database: "./servlab-firewall.db", BPFObject: "./build/firewall_xdp.o", BPFFSPath: "/sys/fs/bpf/servlab-firewall", PIDFile: "/run/servlab-firewall.pid", TCInterfaces: "all"}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err = yaml.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if strings.TrimSpace(c.PIDFile) == "" {
		c.PIDFile = "/run/servlab-firewall.pid"
	}
	if strings.TrimSpace(c.TCInterfaces) == "" {
		c.TCInterfaces = "all"
	}
	return c, nil
}
