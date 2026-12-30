package cli

import (
	"fmt"

	"github.com/shan-mx/lanx/skill"
	"github.com/spf13/cobra"
)

func newSkillsCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skills",
		Short: "Print embedded AI agent instructions",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "get",
		Short: "Print the built-in lanx agent skill prompt",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if a.jsonOut {
				return a.emitSuccess("skills", "", "", map[string]string{
					"name":    "lanx",
					"content": skill.Content,
				})
			}
			_, _ = fmt.Fprint(a.stdout, skill.Content)
			return nil
		},
	})
	return cmd
}
