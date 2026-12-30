package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newCPCmd(a *app) *cobra.Command {
	var (
		explicitAddr string
		noClobber    bool
	)
	cmd := &cobra.Command{
		Use:   "cp <src> <dst>",
		Short: "Copy a regular file between local machine and a paired target with SHA-256 verification",
		Long: `Copy a regular file between local machine and a paired target host.

Use <device>:<remote-path> for the remote side:
  lanx cp ./artifact.tar.gz macbook:~/artifact.tar.gz
  lanx cp -n macbook:~/artifact.tar.gz ./artifact.tar.gz`,
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runCP(a, args[0], args[1], explicitAddr, noClobber)
		},
	}
	cmd.Flags().StringVar(&explicitAddr, "addr", "", "explicit host:port to connect to directly")
	cmd.Flags().BoolVarP(&noClobber, "no-clobber", "n", false, "do not overwrite an existing destination file")
	return cmd
}

func runCP(a *app, src, dst, explicitAddr string, noClobber bool) error {
	srcDev, srcPath, srcRemote := splitRemoteSpec(src)
	dstDev, dstPath, dstRemote := splitRemoteSpec(dst)
	if srcRemote == dstRemote {
		return a.emitError("cp", &protocol.ErrorDetail{
			Code:    protocol.ErrInvalidArgs,
			Message: "exactly one of <src> or <dst> must be remote (<device>:<path>)",
		})
	}

	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("cp", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var progress client.ProgressFunc
	interactive := false
	if !a.jsonOut {
		if f, ok := a.stderr.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			interactive = true
			start := time.Now()
			var lastDraw time.Time
			progress = func(done, total int64) {
				now := time.Now()
				if done < total && now.Sub(lastDraw) < 100*time.Millisecond {
					return
				}
				lastDraw = now
				elapsed := max(now.Sub(start).Seconds(), 0.001)
				mbps := (float64(done) / (1024 * 1024)) / elapsed
				pct := 100.0
				if total > 0 {
					pct = float64(done) * 100 / float64(total)
				}
				_, _ = fmt.Fprintf(a.stderr, "\r%5.1f%%  %s / %s  (%.1f MiB/s)", pct, formatBytes(done), formatBytes(total), mbps)
			}
		}
	}

	var result *client.TransferResult
	if dstRemote {
		result, err = client.Upload(ctx, home, dstDev, explicitAddr, src, dstPath, noClobber, progress)
	} else {
		result, err = client.Download(ctx, home, srcDev, explicitAddr, srcPath, dst, noClobber, progress)
	}
	if interactive {
		_, _ = fmt.Fprintln(a.stderr)
	}
	if err != nil {
		return a.emitError("cp", err)
	}

	if a.jsonOut {
		return a.emitSuccess("cp", result.Device, "lan", result)
	}
	_, _ = fmt.Fprintf(a.stdout, "Copied %s (%d bytes, sha256=%s)\n", result.Remote, result.Bytes, result.SHA256[:12])
	return nil
}

func splitRemoteSpec(s string) (device, path string, isRemote bool) {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return "", s, false
	}
	dev, rest, ok := strings.Cut(s, ":")
	if !ok || dev == "" || rest == "" || strings.ContainsRune(dev, '/') {
		return "", s, false
	}
	return dev, rest, true
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
