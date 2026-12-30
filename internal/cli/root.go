package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
)

// Envelope is the uniform single-line JSON response emitted when --json is set.
type Envelope struct {
	SchemaVersion int                   `json:"schema_version"`
	OK            bool                  `json:"ok"`
	Command       string                `json:"command,omitempty"`
	Device        string                `json:"device,omitempty"`
	Transport     string                `json:"transport,omitempty"`
	Data          any                   `json:"data,omitempty"`
	Error         *protocol.ErrorDetail `json:"error,omitempty"`
}

type exitError struct {
	code    int
	printed bool
	err     error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

type app struct {
	homeFlag string
	jsonOut  bool
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
}

func (a *app) resolveHome() (string, error) {
	return identity.CanonicalHome(a.homeFlag)
}

func (a *app) emitSuccess(command, device, transport string, data any) error {
	if a.jsonOut {
		_ = json.NewEncoder(a.stdout).Encode(Envelope{
			SchemaVersion: 1,
			OK:            true,
			Command:       command,
			Device:        device,
			Transport:     transport,
			Data:          data,
		})
	}
	return nil
}

func (a *app) emitSuccessWithExit(command, device, transport string, data any, exitCode int) error {
	_ = a.emitSuccess(command, device, transport, data)
	if exitCode != 0 {
		return &exitError{code: exitCode, printed: true}
	}
	return nil
}

func (a *app) emitError(command string, err error) error {
	if err == nil {
		return nil
	}
	var ex *exitError
	if errors.As(err, &ex) && ex.printed {
		return ex
	}
	var detail *protocol.ErrorDetail
	if !errors.As(err, &detail) {
		detail = &protocol.ErrorDetail{
			Code:    protocol.ErrInternal,
			Message: err.Error(),
		}
	}
	if a.jsonOut {
		_ = json.NewEncoder(a.stdout).Encode(Envelope{
			SchemaVersion: 1,
			OK:            false,
			Command:       command,
			Device:        detail.Target,
			Error:         detail,
		})
	} else {
		_, _ = fmt.Fprintln(a.stderr, detail.Error())
	}
	code := 1
	if detail.Code == protocol.ErrInvalidArgs {
		code = 2
	}
	return &exitError{code: code, printed: true, err: detail}
}

// Execute runs the lanx CLI with explicit streams and returns a POSIX exit code.
func Execute(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	a := &app{
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	}
	root := newRootCmd(a)
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.Execute()
	if err == nil {
		return 0
	}
	var ex *exitError
	if errors.As(err, &ex) {
		if !ex.printed && ex.err != nil {
			_ = a.emitError("", ex.err)
		}
		return ex.code
	}
	// Cobra flag/arg parsing error.
	_ = a.emitError("", &protocol.ErrorDetail{
		Code:    protocol.ErrInvalidArgs,
		Message: err.Error(),
	})
	return 2
}

func newRootCmd(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:           "lanx",
		Short:         "Encrypted LAN CLI for running commands, jobs, file transfers, and port forwards",
		Long:          "lanx — Run commands, manage jobs, open shells, transfer files, and forward ports across paired LAN machines, even when IP addresses change.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&a.homeFlag, "home", "", "state directory (default ~/.lanx or $LANX_HOME)")
	root.PersistentFlags().BoolVar(&a.jsonOut, "json", false, "emit structured single-line JSON output")

	root.AddGroup(
		&cobra.Group{ID: "connection", Title: "Connection:"},
		&cobra.Group{ID: "remote", Title: "Remote Operations:"},
		&cobra.Group{ID: "admin", Title: "Local Administration:"},
		&cobra.Group{ID: "util", Title: "Utilities:"},
	)

	addGrouped := func(groupID string, cmd *cobra.Command) {
		cmd.GroupID = groupID
		root.AddCommand(cmd)
	}

	addGrouped("connection", newPairCmd(a))
	addGrouped("connection", newDevicesCmd(a))
	addGrouped("connection", newStatusCmd(a))

	addGrouped("remote", newRunCmd(a))
	addGrouped("remote", newShellCmd(a))
	addGrouped("remote", newJobsCmd(a))
	addGrouped("remote", newCPCmd(a))
	addGrouped("remote", newForwardCmd(a))

	addGrouped("admin", newDaemonCmd(a))
	addGrouped("admin", newServiceCmd(a))
	addGrouped("admin", newPeersCmd(a))
	addGrouped("admin", newIDCmd(a))

	addGrouped("util", newSkillsCmd(a))
	addGrouped("util", newVersionCmd(a))

	root.SetHelpCommandGroupID("util")
	root.SetCompletionCommandGroupID("util")
	return root
}
