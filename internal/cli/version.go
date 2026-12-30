package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// Build metadata injected via -ldflags on tagged releases.
var (
	Version = ""
	Commit  = ""
)

func resolvedBuildInfo() (ver, commit string) {
	ver, commit = Version, Commit
	if info, ok := debug.ReadBuildInfo(); ok {
		if ver == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			ver = info.Main.Version
		}
		if commit == "" {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					commit = s.Value
					break
				}
			}
		}
	}
	if ver == "" {
		ver = "dev"
	}
	if commit == "" {
		commit = "unknown"
	}
	return ver, commit
}

func newVersionCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and build information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			ver, commit := resolvedBuildInfo()
			if a.jsonOut {
				return a.emitSuccess("version", "", "", map[string]string{
					"version": ver,
					"commit":  commit,
					"os":      runtime.GOOS,
					"arch":    runtime.GOARCH,
				})
			}
			_, _ = fmt.Fprintf(a.stdout, "lanx %s (%s %s/%s)\n", ver, commit, runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}
