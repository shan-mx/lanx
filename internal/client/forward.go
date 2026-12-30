package client

import (
	"bufio"
	"context"
	"encoding/json"
	"net"

	"github.com/shan-mx/lanx/internal/identity"
	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

// DialAndRelayForward opens an authenticated forward.dial stream to targetSlugOrID
// and relays tcpConn bidirectionally using TLV half-close framing.
func DialAndRelayForward(
	ctx context.Context,
	localID *identity.Identity,
	devStore *store.DeviceStore,
	targetSlugOrID, explicitAddr, remoteHost string,
	remotePort int,
	tcpConn net.Conn,
) error {
	dialCtx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
	res, err := DialTargetWith(dialCtx, localID, devStore, targetSlugOrID, explicitAddr)
	cancel()
	if err != nil {
		return err
	}
	defer res.Conn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = res.Conn.Close()
	})
	defer stopCancel()

	paramsRaw, err := json.Marshal(protocol.ForwardDialParams{
		Host: remoteHost,
		Port: remotePort,
	})
	if err != nil {
		return err
	}
	reqID := RandomRequestID()
	br := bufio.NewReader(res.Conn)
	var resp protocol.ForwardDialResponse
	if err := RPCJSONLine(res.Conn, br, protocol.Request{
		Method:    protocol.MethodForwardDial,
		RequestID: reqID,
		Params:    paramsRaw,
	}, &resp, res.Device.Slug, reqID, protocol.StateNotStarted); err != nil {
		return err
	}
	if !resp.OK {
		if resp.Error != nil {
			return resp.Error
		}
		return &protocol.ErrorDetail{Code: protocol.ErrInternal, Target: res.Device.Slug, Message: "forward.dial failed"}
	}
	return protocol.RelayLoopback(ctx, br, res.Conn, tcpConn)
}
