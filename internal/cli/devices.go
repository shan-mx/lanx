package cli

import (
	"fmt"
	"strings"

	"github.com/shan-mx/lanx/internal/store"
	"github.com/spf13/cobra"
)

func newDevicesCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "Manage paired target machines reachable from this controller",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runDevicesList(a)
		},
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List paired target devices",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runDevicesList(a)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "rename <old-slug-or-id> <new-slug>",
		Short: "Assign a new local slug to a paired device",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("devices", err)
			}
			ds := store.OpenDeviceStore(home)
			if err := ds.Rename(args[0], args[1]); err != nil {
				return a.emitError("devices", err)
			}
			if a.jsonOut {
				return a.emitSuccess("devices", args[1], "", map[string]string{
					"old": args[0],
					"new": args[1],
				})
			}
			_, _ = fmt.Fprintf(a.stdout, "Renamed %s -> %s\n", args[0], args[1])
			return nil
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:     "remove <slug-or-id>",
		Aliases: []string{"rm"},
		Short:   "Remove a paired device from the local controller (does not revoke on the remote host)",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("devices", err)
			}
			removed, err := store.OpenDeviceStore(home).Remove(args[0])
			if err != nil {
				return a.emitError("devices", err)
			}
			if a.jsonOut {
				return a.emitSuccess("devices", removed.Slug, "", removed)
			}
			_, _ = fmt.Fprintf(a.stdout, "Removed local device %s (%s). Note: run 'lanx peers revoke' on the target to revoke remote trust.\n",
				removed.Slug, removed.DeviceID)
			return nil
		},
	})

	return cmd
}

func runDevicesList(a *app) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("devices", err)
	}
	list, err := store.OpenDeviceStore(home).List()
	if err != nil {
		return a.emitError("devices", err)
	}
	if a.jsonOut {
		return a.emitSuccess("devices", "", "", list)
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(a.stdout, "No paired devices. Run 'lanx pair join' to add a target.")
		return nil
	}
	for _, d := range list {
		_, _ = fmt.Fprintf(a.stdout, "%s\t%s\t%s/%s\taddrs=%s\n",
			d.Slug, d.DeviceID, d.OS, d.Arch, strings.Join(d.LANAddrs, ","))
	}
	return nil
}
