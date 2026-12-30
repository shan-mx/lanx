//go:build darwin

package service

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func plistPath(stateDir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", Label(stateDir)+".plist"), nil
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func plistContent(stateDir, pathEnv string, argv []string) string {
	var args strings.Builder
	for _, arg := range argv {
		fmt.Fprintf(&args, "<string>%s</string>\n", xmlEscape(arg))
	}
	logPath := filepath.Join(stateDir, "daemon.log")
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!-- %s -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array>%s</array>
<key>EnvironmentVariables</key><dict><key>PATH</key><string>%s</string></dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, managedMarker, Label(stateDir), args.String(), xmlEscape(pathEnv), xmlEscape(logPath), xmlEscape(logPath))
}

func enable(stateDir, binaryPath, pathEnv, listen string) error {
	path, err := plistPath(stateDir)
	if err != nil {
		return err
	}
	args, err := daemonArgs(path, binaryPath, stateDir, listen)
	if err != nil {
		return err
	}
	if err := writeManaged(path, plistContent(stateDir, pathEnv, args)); err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := Label(stateDir)
	_, _ = command("launchctl", "bootout", domain+"/"+label)
	_, _ = command("launchctl", "enable", domain+"/"+label)
	_, err = command("launchctl", "bootstrap", domain, path)
	return err
}

func Inspect(stateDir string) (Registration, error) {
	path, err := plistPath(stateDir)
	if err != nil {
		return Registration{}, err
	}
	reg, err := readRegistration(path, "launchd")
	if err != nil {
		return reg, err
	}
	if reg.Present {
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
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := Label(stateDir)
	if out, err := command("launchctl", "bootout", domain+"/"+label); err != nil {
		msg := strings.ToLower(string(out))
		if !strings.Contains(msg, "could not find service") && !strings.Contains(msg, "no such process") {
			if running, serr := Status(stateDir); serr == nil && running {
				return err
			}
		}
	}
	_, _ = command("launchctl", "disable", domain+"/"+label)
	return removeManaged(reg.Location)
}

func Status(stateDir string) (bool, error) {
	out, err := command("launchctl", "print", "gui/"+strconv.Itoa(os.Getuid())+"/"+Label(stateDir))
	if err != nil {
		if strings.Contains(string(out), "Could not find service") {
			return false, nil
		}
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "state = running" {
			return true, nil
		}
		if strings.HasPrefix(line, "pid = ") {
			if pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid = "))); err == nil && pid > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}
