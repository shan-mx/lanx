package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

// Client communicates with the local lanx daemon over its Unix domain socket.
type Client struct {
	home string
	http *http.Client
}

// NewClient constructs a local control client for home with the given timeout.
func NewClient(home string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	sock := SocketPath(home)
	return &Client{
		home: home,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					if err := ValidateSocketDir(filepath.Dir(sock)); err != nil {
						return nil, err
					}
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
		},
	}
}

func (c *Client) Status() (Status, error) {
	var st Status
	err := c.getJSON("/status", &st)
	return st, err
}

func (c *Client) ListPeers() ([]store.Peer, error) {
	var peers []store.Peer
	err := c.getJSON("/peers", &peers)
	return peers, err
}

func (c *Client) RevokePeer(peer string) (store.Peer, error) {
	var removed store.Peer
	err := c.postJSON("/peers/revoke", RevokePeerRequest{Peer: peer}, &removed)
	return removed, err
}

func (c *Client) ListForwards() ([]ForwardStatus, error) {
	var list []ForwardStatus
	err := c.getJSON("/forwards", &list)
	return list, err
}

func (c *Client) AddForward(rule store.ForwardRule) (ForwardStatus, error) {
	var added ForwardStatus
	err := c.postJSON("/forwards", rule, &added)
	return added, err
}

func (c *Client) RemoveForward(target string) (store.ForwardRule, error) {
	var removed store.ForwardRule
	err := c.postJSON("/forwards/remove", RemoveForwardRequest{Target: target}, &removed)
	return removed, err
}

// OpenPair starts a streaming NDJSON pairing request; caller must close the returned response body.
func (c *Client) OpenPair(ctx context.Context, req OpenPairRequest) (*http.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://lanx/pair/open", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return nil, decodeControlError(resp)
	}
	return resp, nil
}

func (c *Client) DecidePair(pairID string, approve bool) error {
	body, err := json.Marshal(PairDecideRequest{PairID: pairID, Approve: approve})
	if err != nil {
		return err
	}
	resp, err := c.http.Post("http://lanx/pair/decide", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return decodeControlError(resp)
	}
	return nil
}

func (c *Client) getJSON(path string, dst any) error {
	resp, err := c.http.Get("http://lanx" + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeControlError(resp)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func (c *Client) postJSON(path string, payload any, dst any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := c.http.Post("http://lanx"+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeControlError(resp)
	}
	if dst == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func decodeControlError(resp *http.Response) error {
	var det protocol.ErrorDetail
	if err := json.NewDecoder(resp.Body).Decode(&det); err == nil && det.Code != "" {
		return &det
	}
	return fmt.Errorf("daemon control HTTP %d", resp.StatusCode)
}
