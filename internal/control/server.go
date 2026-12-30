package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/shan-mx/lanx/internal/protocol"
	"github.com/shan-mx/lanx/internal/store"
)

const maxControlBodyBytes = 64 * 1024

// Backend defines the narrow daemon operations exposed over the local control socket.
type Backend interface {
	Status() Status
	ListPeers() []store.Peer
	RevokePeer(peer string) (store.Peer, error)
	ListForwards() []ForwardStatus
	AddForward(rule store.ForwardRule) (ForwardStatus, error)
	RemoveForward(target string) (store.ForwardRule, error)
	ServePairOpen(ctx context.Context, req OpenPairRequest, emit func(PairEvent)) error
	DecidePair(pairID string, approve bool) error
}

// NewHandler constructs the HTTP mux for the local Unix control socket.
func NewHandler(b Backend) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, b.Status())
	})

	mux.HandleFunc("GET /peers", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, b.ListPeers())
	})

	mux.HandleFunc("POST /peers/revoke", func(w http.ResponseWriter, r *http.Request) {
		var req RevokePeerRequest
		if err := decodeBoundedJSON(r, &req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
			return
		}
		removed, err := b.RevokePeer(req.Peer)
		if err != nil {
			writeErrorJSON(w, statusForErr(err, http.StatusNotFound), err)
			return
		}
		writeJSON(w, removed)
	})

	mux.HandleFunc("GET /forwards", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, b.ListForwards())
	})

	mux.HandleFunc("POST /forwards", func(w http.ResponseWriter, r *http.Request) {
		var rule store.ForwardRule
		if err := decodeBoundedJSON(r, &rule); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
			return
		}
		added, err := b.AddForward(rule)
		if err != nil {
			writeErrorJSON(w, statusForErr(err, http.StatusInternalServerError), err)
			return
		}
		writeJSON(w, added)
	})

	mux.HandleFunc("POST /forwards/remove", func(w http.ResponseWriter, r *http.Request) {
		var req RemoveForwardRequest
		if err := decodeBoundedJSON(r, &req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
			return
		}
		removed, err := b.RemoveForward(req.Target)
		if err != nil {
			writeErrorJSON(w, statusForErr(err, http.StatusInternalServerError), err)
			return
		}
		writeJSON(w, removed)
	})

	mux.HandleFunc("POST /pair/open", func(w http.ResponseWriter, r *http.Request) {
		var req OpenPairRequest
		if err := decodeBoundedJSON(r, &req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
			return
		}
		flusher, _ := w.(http.Flusher)
		started := false
		emit := func(ev PairEvent) {
			if !started {
				w.Header().Set("Content-Type", "application/x-ndjson")
				w.WriteHeader(http.StatusOK)
				started = true
			}
			raw, _ := json.Marshal(ev)
			_, _ = w.Write(append(raw, '\n'))
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err := b.ServePairOpen(r.Context(), req, emit); err != nil && !started {
			writeErrorJSON(w, statusForErr(err, http.StatusInternalServerError), err)
		}
	})

	mux.HandleFunc("POST /pair/decide", func(w http.ResponseWriter, r *http.Request) {
		var req PairDecideRequest
		if err := decodeBoundedJSON(r, &req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, &protocol.ErrorDetail{Code: protocol.ErrInvalidArgs, Message: err.Error()})
			return
		}
		if err := b.DecidePair(req.PairID, req.Approve); err != nil {
			writeErrorJSON(w, statusForErr(err, http.StatusNotFound), err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

func decodeBoundedJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxControlBodyBytes))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrorJSON(w http.ResponseWriter, status int, err error) {
	var det *protocol.ErrorDetail
	if !errors.As(err, &det) {
		det = &protocol.ErrorDetail{Code: protocol.ErrInternal, Message: err.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(det)
}

func statusForErr(err error, fallback int) int {
	var det *protocol.ErrorDetail
	if errors.As(err, &det) {
		switch det.Code {
		case protocol.ErrInvalidArgs:
			return http.StatusBadRequest
		case protocol.ErrNotFound:
			return http.StatusNotFound
		case protocol.ErrAlreadyExists:
			return http.StatusConflict
		case protocol.ErrPermissionDenied:
			return http.StatusForbidden
		}
	}
	return fallback
}
