package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

//go:embed locales/*.json
var locales embed.FS
var messages map[string]string

func language(lang string) error {
	data, err := locales.ReadFile("locales/" + lang + ".json")
	if err != nil {
		return fmt.Errorf(msg("bad_lang"), lang)
	}
	return json.Unmarshal(data, &messages)
}

func msg(key string, args ...any) string {
	if len(args) == 0 {
		return messages[key]
	}
	return fmt.Sprintf(messages[key], args...)
}

func settings() (map[string]string, error) {
	if err := language("en"); err != nil {
		return nil, err
	}
	data, err := os.ReadFile("/etc/ipban.conf")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf(msg("bad_config"), line)
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	lang := os.Getenv("IPBAN_LANG")
	if lang == "" {
		lang = values["IPBAN_LANG"]
	}
	if lang != "" && lang != "en" {
		return values, language(lang)
	}
	return values, nil
}

type config struct {
	sshEnabled          bool
	sshFailures         int
	sshWindow, sshBan   time.Duration
	scanMode            string
	scanPorts           int
	scanWindow, scanBan time.Duration
}

func configure(values map[string]string) (config, error) {
	cfg := config{true, 5, 10 * time.Minute, 24 * time.Hour, "observe", 10, 10 * time.Minute, 24 * time.Hour}
	for k, v := range values {
		var err error
		switch k {
		case "IPBAN_LANG":
			continue
		case "SSH_ENABLED":
			cfg.sshEnabled, err = strconv.ParseBool(v)
		case "SSH_FAILURES":
			cfg.sshFailures, err = strconv.Atoi(v)
		case "SSH_WINDOW":
			cfg.sshWindow, err = duration(v)
		case "SSH_BAN":
			cfg.sshBan, err = duration(v)
		case "SCAN_MODE":
			cfg.scanMode = v
		case "SCAN_PORTS":
			cfg.scanPorts, err = strconv.Atoi(v)
		case "SCAN_WINDOW":
			cfg.scanWindow, err = duration(v)
		case "SCAN_BAN":
			cfg.scanBan, err = duration(v)
		default:
			return cfg, fmt.Errorf(msg("bad_config"), k)
		}
		if err != nil || cfg.sshFailures < 1 || cfg.sshFailures > 100 || cfg.scanPorts < 1 || cfg.scanPorts > scanSize ||
			(cfg.scanMode != "enforce" && cfg.scanMode != "observe" && cfg.scanMode != "off") {
			return cfg, fmt.Errorf(msg("bad_config"), k+"="+v)
		}
	}
	return cfg, nil
}
