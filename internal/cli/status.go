package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
)

func newStatusCmd(a *app) *cobra.Command {
	var explicitAddr string
	cmd := &cobra.Command{
		Use:   "status <device>",
		Short: "Probe a paired target host over LAN and refresh its cached address",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("status", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
			res, err := client.DialTarget(ctx, home, args[0], explicitAddr)
			cancel()
			if err != nil {
				return a.emitError("status", err)
			}
			defer res.Conn.Close()

			reqID := client.RandomRequestID()
			br := bufio.NewReader(res.Conn)
			var resp protocol.StatusResponse
			if err := client.RPCJSONLine(res.Conn, br, protocol.Request{
				Method:    protocol.MethodStatus,
				RequestID: reqID,
			}, &resp, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
				return a.emitError("status", err)
			}
			if !resp.OK {
				if resp.Error != nil {
					return a.emitError("status", resp.Error)
				}
				return a.emitError("status", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "host status query failed"})
			}

			data := map[string]any{
				"slug": res.Device.Slug,
				"addr": res.Addr,
				"host": resp.Host,
			}
			if a.jsonOut {
				return a.emitSuccess("status", res.Device.Slug, "lan", data)
			}
			_, _ = fmt.Fprintf(a.stdout, "Device:    %s (%s)\nStatus:    online via %s\nPlatform:  %s/%s\nLAN Addrs: %s\n",
				res.Device.Slug, resp.Host.DeviceID, res.Addr, resp.Host.OS, resp.Host.Arch, strings.Join(resp.Host.LANAddrs, ", "))
			return nil
		},
	}
	cmd.Flags().StringVar(&explicitAddr, "addr", "", "explicit host:port to probe directly without discovery fallback")
	return cmd
}
