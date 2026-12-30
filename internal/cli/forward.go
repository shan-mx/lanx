package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/control"
	"github.com/shan-mx/lanx/internal/daemon"
	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
	"github.com/spf13/cobra"
)

const maxLocalForwardConns = 64

type forwardBinding struct {
	ListenAddr string `json:"listen_addr"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
}

func newForwardCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "forward",
		Short: "Forward local loopback TCP ports to a paired target's loopback ports",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runForwardList(a)
		},
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List persistent port-forward rules and runtime state",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runForwardList(a)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "add <device> <spec> [spec...]",
		Short: "Add persistent loopback port forwards managed by the local lanx daemon",
		Long: `Add persistent loopback port forwards managed by the local lanx daemon.

Supported specs:
  PORT | LOCAL_PORT:REMOTE_PORT | LOCAL_HOST:LOCAL_PORT:REMOTE_PORT | LOCAL_HOST:LOCAL_PORT:REMOTE_HOST:REMOTE_PORT`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runForwardAdd(a, args[0], args[1:])
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:     "remove <port|listen-addr|id>",
		Aliases: []string{"rm"},
		Short:   "Remove a persistent port-forward rule",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runForwardRemove(a, args[0])
		},
	})

	var explicitAddr string
	runCmd := &cobra.Command{
		Use:   "run <device> <spec> [spec...]",
		Short: "Run foreground-only loopback port forwards until Ctrl-C",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runForwardForeground(ctx, a, args[0], args[1:], explicitAddr, nil)
		},
	}
	runCmd.Flags().StringVar(&explicitAddr, "addr", "", "explicit host:port to connect to directly")
	cmd.AddCommand(runCmd)

	return cmd
}

func runForwardList(a *app) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("forward", err)
	}
	items, err := listForwards(home)
	if err != nil {
		return a.emitError("forward", err)
	}
	if a.jsonOut {
		return a.emitSuccess("forward", "", "", items)
	}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(a.stdout, "No configured forwards.")
		return nil
	}
	for _, item := range items {
		remote := net.JoinHostPort(item.RemoteHost, strconv.Itoa(item.RemotePort))
		extra := ""
		if item.LastError != "" {
			extra = "\terror=" + item.LastError
		}
		_, _ = fmt.Fprintf(a.stdout, "%s\t%s\t%s -> %s (%s)%s\n", item.ID, item.State, item.ListenAddr, item.DeviceSlug, remote, extra)
	}
	return nil
}

func runForwardAdd(a *app, targetSlug string, rawSpecs []string) error {
	// Parse and validate every spec upfront before applying any change.
	specs := make([]store.ForwardSpec, 0, len(rawSpecs))
	seenListen := make(map[string]struct{}, len(rawSpecs))
	for _, raw := range rawSpecs {
		spec, err := store.ParseForwardSpec(raw, false)
		if err != nil {
			return a.emitError("forward", err)
		}
		addr := spec.ListenAddr()
		if _, dup := seenListen[addr]; dup {
			return a.emitError("forward", &protocol.ErrorDetail{
				Code:    protocol.ErrInvalidArgs,
				Message: fmt.Sprintf("duplicate local listen address %s in arguments", addr),
			})
		}
		seenListen[addr] = struct{}{}
		specs = append(specs, spec)
	}

	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("forward", err)
	}
	dev, err := store.OpenDeviceStore(home).Get(targetSlug)
	if err != nil {
		return a.emitError("forward", err)
	}

	ctrl := control.NewClient(home, 0)
	daemonUp := false
	if _, err := ctrl.Status(); err == nil {
		daemonUp = true
	}

	added := make([]control.ForwardStatus, 0, len(specs))
	if daemonUp {
		for _, spec := range specs {
			st, err := ctrl.AddForward(store.ForwardRule{
				DeviceID:   dev.DeviceID,
				DeviceSlug: dev.Slug,
				ListenAddr: spec.ListenAddr(),
				RemoteHost: spec.RemoteHost,
				RemotePort: spec.RemotePort,
			})
			if err != nil {
				// Roll back earlier rules in this batch so multi-spec adds stay atomic.
				for _, prev := range added {
					_, _ = ctrl.RemoveForward(prev.ID)
				}
				return a.emitError("forward", err)
			}
			added = append(added, st)
		}
	} else {
		lock, err := daemon.AcquireStateLock(home)
		if err != nil {
			return a.emitError("forward", err)
		}
		defer lock.Close()

		existing, err := store.LoadForwards(home)
		if err != nil {
			return a.emitError("forward", err)
		}
		next := append([]store.ForwardRule(nil), existing...)
		for _, spec := range specs {
			rule, err := store.PrepareForwardRule(store.ForwardRule{
				DeviceID:   dev.DeviceID,
				DeviceSlug: dev.Slug,
				ListenAddr: spec.ListenAddr(),
				RemoteHost: spec.RemoteHost,
				RemotePort: spec.RemotePort,
			})
			if err != nil {
				return a.emitError("forward", err)
			}
			for _, ex := range next {
				if ex.ListenAddr == rule.ListenAddr {
					return a.emitError("forward", &protocol.ErrorDetail{
						Code:    protocol.ErrAlreadyExists,
						Message: fmt.Sprintf("listen address %s is already forwarded (%s)", rule.ListenAddr, ex.ID),
					})
				}
			}
			next = append(next, rule)
			added = append(added, control.ForwardStatus{ForwardRule: rule, State: "stopped"})
		}
		if err := store.SaveForwards(home, next); err != nil {
			return a.emitError("forward", err)
		}
	}

	if a.jsonOut {
		return a.emitSuccess("forward", dev.Slug, "lan", added)
	}
	for _, st := range added {
		remote := net.JoinHostPort(st.RemoteHost, strconv.Itoa(st.RemotePort))
		_, _ = fmt.Fprintf(a.stdout, "added %s (%s) %s -> %s (%s)\n", st.ID, st.State, st.ListenAddr, st.DeviceSlug, remote)
	}
	return nil
}

func runForwardRemove(a *app, target string) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("forward", err)
	}
	removed, err := removeForward(home, target)
	if err != nil {
		return a.emitError("forward", err)
	}
	if a.jsonOut {
		return a.emitSuccess("forward", removed.DeviceSlug, "", removed)
	}
	_, _ = fmt.Fprintf(a.stdout, "removed %s (%s -> %s)\n", removed.ID, removed.ListenAddr, removed.DeviceSlug)
	return nil
}

func runForwardForeground(
	ctx context.Context,
	a *app,
	targetSlug string,
	rawSpecs []string,
	explicitAddr string,
	onReady func([]forwardBinding),
) error {
	specs := make([]store.ForwardSpec, 0, len(rawSpecs))
	for _, raw := range rawSpecs {
		spec, err := store.ParseForwardSpec(raw, true)
		if err != nil {
			return a.emitError("forward", err)
		}
		specs = append(specs, spec)
	}

	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("forward", err)
	}
	localID, _, err := identity.LoadOrCreate(home)
	if err != nil {
		return a.emitError("forward", err)
	}
	devStore := store.OpenDeviceStore(home)
	dev, err := devStore.Get(targetSlug)
	if err != nil {
		return a.emitError("forward", err)
	}

	type listenerEntry struct {
		ln   net.Listener
		spec store.ForwardSpec
	}
	entries := make([]listenerEntry, 0, len(specs))
	bindings := make([]forwardBinding, 0, len(specs))
	closeAll := func() {
		for _, e := range entries {
			_ = e.ln.Close()
		}
	}
	for _, spec := range specs {
		ln, err := net.Listen("tcp", spec.ListenAddr())
		if err != nil {
			closeAll()
			return a.emitError("forward", &protocol.ErrorDetail{
				Code:    protocol.ErrInternal,
				Target:  dev.Slug,
				Message: fmt.Sprintf("listen %s: %v", spec.ListenAddr(), err),
			})
		}
		entries = append(entries, listenerEntry{ln: ln, spec: spec})
		bindings = append(bindings, forwardBinding{
			ListenAddr: ln.Addr().String(),
			RemoteHost: spec.RemoteHost,
			RemotePort: spec.RemotePort,
		})
	}
	defer closeAll()

	if onReady != nil {
		onReady(bindings)
	}
	if a.jsonOut {
		_ = a.emitSuccess("forward", dev.Slug, "lan", bindings)
	} else {
		for _, b := range bindings {
			_, _ = fmt.Fprintf(a.stdout, "Forwarding %s -> %s (%s:%d)\n", b.ListenAddr, dev.Slug, b.RemoteHost, b.RemotePort)
		}
	}

	stopClose := context.AfterFunc(ctx, closeAll)
	defer stopClose()

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxLocalForwardConns)
	for _, entry := range entries {
		wg.Add(1)
		go func(e listenerEntry) {
			defer wg.Done()
			var connWG sync.WaitGroup
			for {
				c, err := e.ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						break
					}
					continue
				}
				select {
				case sem <- struct{}{}:
				default:
					_ = c.Close()
					continue
				}
				connWG.Add(1)
				go func(localConn net.Conn) {
					defer connWG.Done()
					defer func() { <-sem }()
					defer localConn.Close()
					if err := client.DialAndRelayForward(
						ctx, localID, devStore,
						dev.DeviceID, explicitAddr, e.spec.RemoteHost, e.spec.RemotePort,
						localConn,
					); err != nil && ctx.Err() == nil && !a.jsonOut {
						_, _ = fmt.Fprintf(a.stderr, "forward %s -> %s: %v\n", e.ln.Addr(), dev.Slug, err)
					}
				}(c)
			}
			connWG.Wait()
		}(entry)
	}
	wg.Wait()
	return nil
}

func listForwards(home string) ([]control.ForwardStatus, error) {
	if items, err := control.NewClient(home, 0).ListForwards(); err == nil {
		return items, nil
	}
	rules, err := store.LoadForwards(home)
	if err != nil {
		return nil, err
	}
	out := make([]control.ForwardStatus, len(rules))
	for i, r := range rules {
		out[i] = control.ForwardStatus{ForwardRule: r, State: "stopped"}
	}
	return out, nil
}

func removeForward(home, target string) (store.ForwardRule, error) {
	ctrl := control.NewClient(home, 0)
	if _, err := ctrl.Status(); err == nil {
		return ctrl.RemoveForward(target)
	}
	lock, err := daemon.AcquireStateLock(home)
	if err != nil {
		return store.ForwardRule{}, err
	}
	defer lock.Close()

	rules, err := store.LoadForwards(home)
	if err != nil {
		return store.ForwardRule{}, err
	}
	var matchIdx []int
	for i, r := range rules {
		if store.MatchForwardRule(r, target) {
			matchIdx = append(matchIdx, i)
		}
	}
	if len(matchIdx) == 0 {
		return store.ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrNotFound, Message: fmt.Sprintf("no forward matching %q", target)}
	}
	if len(matchIdx) > 1 {
		return store.ForwardRule{}, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: fmt.Sprintf("forward target %q matches %d rules; specify listen_addr or id", target, len(matchIdx))}
	}
	idx := matchIdx[0]
	removed := rules[idx]
	next := append(rules[:idx], rules[idx+1:]...)
	if err := store.SaveForwards(home, next); err != nil {
		return store.ForwardRule{}, err
	}
	return removed, nil
}
