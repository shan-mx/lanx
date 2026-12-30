package cli

import (
	"fmt"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/spf13/cobra"
)

func newIDCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "id",
		Short: "Show local device ID and X25519 fingerprint (auto-initializes on first run)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			home, err := a.resolveHome()
			if err != nil {
				return a.emitError("id", err)
			}
			id, created, err := identity.LoadOrCreate(home)
			if err != nil {
				return a.emitError("id", err)
			}
			data := map[string]any{
				"device_id":         id.DeviceID,
				"fingerprint":       identity.Fingerprint(id.X25519Pub),
				"short_fingerprint": identity.ShortFingerprint(id.X25519Pub),
				"home":              home,
				"created":           created,
			}
			if a.jsonOut {
				return a.emitSuccess("id", "", "", data)
			}
			_, _ = fmt.Fprintf(a.stdout, "Device ID:   %s\nFingerprint: %s\nShort FP:    %s\nHome:        %s\n",
				id.DeviceID, identity.Fingerprint(id.X25519Pub), identity.ShortFingerprint(id.X25519Pub), home)
			return nil
		},
	}
}
