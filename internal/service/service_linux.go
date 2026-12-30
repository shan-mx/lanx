//go:build linux

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func configPath(parts ...string) (string, error) {
	if base := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); base != "" {
		return filepath.Join(append([]string{base}, parts...)...), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home, ".config"}, parts...)...), nil
}

func unitName(stateDir string) string { return Label(stateDir) + ".service" }

func unitPath(stateDir string) (string, error) {
	return configPath("systemd", "user", unitName(stateDir))
}

func userManagerAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "--user", "show-environment").Run() == nil
}

func systemdArg(value string) string {
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	value = strings.ReplaceAll(value, "\n", "\\n")
	value = strings.ReplaceAll(value, "\r", "\\r")
	value = strings.ReplaceAll(value, "\t", "\\t")
	return "\"" + value + "\""
}

func unitContent(args []string, pathEnv string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if i > 0 {
			arg = strings.ReplaceAll(arg, "$", "$$")
		}
		quoted[i] = systemdArg(arg)
	}
	return fmt.Sprintf("# %s\n[Unit]\nDescription=lanx Daemon\nStartLimitIntervalSec=120\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart=%s\nEnvironment=%s\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
		managedMarker, strings.Join(quoted, " "), systemdArg("PATH="+pathEnv))
}

func enable(stateDir, binaryPath, pathEnv, listen string) error {
	if !userManagerAvailable() {
		return errors.New("systemd --user manager is not available")
	}
	path, err := unitPath(stateDir)
	if err != nil {
		return err
	}
	args, err := daemonArgs(path, binaryPath, stateDir, listen)
	if err != nil {
		return err
	}
	if err := writeManaged(path, unitContent(args, pathEnv)); err != nil {
		return err
	}
	if _, err := command("systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	if _, err := command("systemctl", "--user", "enable", unitName(stateDir)); err != nil {
		return err
	}
	_, err = command("systemctl", "--user", "restart", unitName(stateDir))
	return err
}

func Inspect(stateDir string) (Registration, error) {
	path, err := unitPath(stateDir)
	if err != nil {
		return Registration{}, err
	}
	reg, err := readRegistration(path, "systemd")
	if err != nil {
		return reg, err
	}
	if reg.Present {
		link := filepath.Join(filepath.Dir(path), "default.target.wants", unitName(stateDir))
		st, e := os.Lstat(link)
		reg.Enabled = e == nil && st.Mode()&os.ModeSymlink != 0
		reg.Running, _ = Status(stateDir)
	}
	return reg, nil
}

func Disable(stateDir string) error {
	reg, err := Inspect(stateDir)
	if err != nil || !reg.Present {
		return err
	}
	if !reg.Managed {
		return fmt.Errorf("autostart entry is not managed by lanx: %s", reg.Location)
	}
	if userManagerAvailable() {
		if out, err := command("systemctl", "--user", "disable", "--now", unitName(stateDir)); err != nil {
			msg := strings.ToLower(string(out))
			if !strings.Contains(msg, "not loaded") && !strings.Contains(msg, "does not exist") {
				return err
			}
		}
		if running, serr := Status(stateDir); serr == nil && running {
			return fmt.Errorf("failed to stop running systemd unit %s", unitName(stateDir))
		}
	}
	if err := removeManaged(reg.Location); err != nil {
		return err
	}
	if userManagerAvailable() {
		_, _ = command("systemctl", "--user", "daemon-reload")
	}
	return nil
}

func Status(stateDir string) (bool, error) {
	if !userManagerAvailable() {
		return false, nil
	}
	out, err := command("systemctl", "--user", "is-active", unitName(stateDir))
	if err != nil {
		v := strings.TrimSpace(string(out))
		if v == "inactive" || v == "failed" || v == "unknown" {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(out)) == "active", nil
}
