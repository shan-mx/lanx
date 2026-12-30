package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/shan-mx/lanx/internal/client"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/spf13/cobra"
)

func newJobsCmd(a *app) *cobra.Command {
	var explicitAddr string
	cmd := &cobra.Command{
		Use:   "jobs",
		Short: "Inspect and manage remote jobs on a paired target host",
	}
	cmd.PersistentFlags().StringVar(&explicitAddr, "addr", "", "explicit host:port to connect to directly")

	cmd.AddCommand(&cobra.Command{
		Use:   "list <device>",
		Short: "List recent and running jobs owned by this controller on <device>",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runJobsList(a, args[0], explicitAddr)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "status <device> <job-id-or-request-id>",
		Short: "Inspect status of a remote job",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runJobsAction(a, protocol.MethodJobsStatus, args[0], args[1], explicitAddr)
		},
	})

	var tailBytes int
	logsCmd := &cobra.Command{
		Use:   "logs <device> <job-id-or-request-id>",
		Short: "Fetch tailed output logs of a remote job",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runJobsLogs(a, args[0], args[1], tailBytes, explicitAddr)
		},
	}
	logsCmd.Flags().IntVar(&tailBytes, "tail", 32*1024, "maximum trailing bytes to return (capped at 48 KiB)")
	cmd.AddCommand(logsCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "kill <device> <job-id-or-request-id>",
		Short: "Terminate a running remote job and its process group",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return runJobsAction(a, protocol.MethodJobsKill, args[0], args[1], explicitAddr)
		},
	})

	return cmd
}

func runJobsList(a *app, targetSlug, explicitAddr string) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("jobs", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	res, err := client.DialTarget(ctx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return a.emitError("jobs", err)
	}
	defer res.Conn.Close()

	reqID := client.RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var resp protocol.JobsListResponse
	if err := client.RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodJobsList,
		RequestID: reqID,
	}, &resp, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
		return a.emitError("jobs", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			return a.emitError("jobs", resp.Error)
		}
		return a.emitError("jobs", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "jobs list failed"})
	}
	if a.jsonOut {
		return a.emitSuccess("jobs", res.Device.Slug, "lan", resp.Jobs)
	}
	if len(resp.Jobs) == 0 {
		_, _ = fmt.Fprintln(a.stdout, "No jobs found.")
		return nil
	}
	for _, j := range resp.Jobs {
		exitStr := "-"
		if j.ExitCode != nil {
			exitStr = fmt.Sprintf("%d", *j.ExitCode)
		}
		_, _ = fmt.Fprintf(a.stdout, "%s\t%s\texit=%s\t%s\n", j.JobID, j.Status, exitStr, strings.Join(j.Command, " "))
	}
	return nil
}

func runJobsAction(a *app, method, targetSlug, jobID, explicitAddr string) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("jobs", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	res, err := client.DialTarget(ctx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return a.emitError("jobs", err)
	}
	defer res.Conn.Close()

	paramsRaw, _ := json.Marshal(protocol.JobIDParams{ID: jobID})
	reqID := client.RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var resp protocol.JobStatusResponse
	afterState := protocol.StateNotStarted
	if method == protocol.MethodJobsKill {
		afterState = protocol.StateUnknown
	}
	if err := client.RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    method,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &resp, res.Device.Slug, reqID, afterState); err != nil {
		return a.emitError("jobs", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			return a.emitError("jobs", resp.Error)
		}
		return a.emitError("jobs", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: method + " failed"})
	}
	if a.jsonOut {
		return a.emitSuccess("jobs", res.Device.Slug, "lan", resp.Job)
	}
	if resp.Job != nil {
		exitStr := "-"
		if resp.Job.ExitCode != nil {
			exitStr = fmt.Sprintf("%d", *resp.Job.ExitCode)
		}
		_, _ = fmt.Fprintf(a.stdout, "Job:     %s\nStatus:  %s\nExit:    %s\nCommand: %s\n",
			resp.Job.JobID, resp.Job.Status, exitStr, strings.Join(resp.Job.Command, " "))
	}
	return nil
}

func runJobsLogs(a *app, targetSlug, jobID string, tailBytes int, explicitAddr string) error {
	home, err := a.resolveHome()
	if err != nil {
		return a.emitError("jobs", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), client.DefaultDialTimeout)
	res, err := client.DialTarget(ctx, home, targetSlug, explicitAddr)
	cancel()
	if err != nil {
		return a.emitError("jobs", err)
	}
	defer res.Conn.Close()

	paramsRaw, _ := json.Marshal(protocol.JobLogsParams{ID: jobID, TailBytes: tailBytes})
	reqID := client.RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var resp protocol.JobLogsResponse
	if err := client.RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodJobsLogs,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &resp, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
		return a.emitError("jobs", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			return a.emitError("jobs", resp.Error)
		}
		return a.emitError("jobs", &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "jobs logs failed"})
	}
	if a.jsonOut {
		return a.emitSuccess("jobs", res.Device.Slug, "lan", map[string]any{
			"job_id":    resp.JobID,
			"status":    resp.Status,
			"output":    resp.Output,
			"truncated": resp.Truncated,
		})
	}
	_, _ = fmt.Fprint(a.stdout, resp.Output)
	return nil
}
