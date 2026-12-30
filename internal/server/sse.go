package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSONError(w, http.StatusMethodNotAllowed, "stream endpoint accepts GET only")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	select {
	case s.sseSem <- struct{}{}:
		defer func() { <-s.sseSem }()
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "too many concurrent stream clients")
		return
	}

	redactResp := r.URL.Query().Get("redact") == "1"
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	var lastSig string
	lastPush := time.Now()
	sendSnapshot := func(force bool) {
		snap, err := s.loadSnapshot(r.Context(), force, redactResp)
		if err != nil {
			_, _ = fmt.Fprintf(w, ": transient error\n\n")
			flusher.Flush()
			lastPush = time.Now()
			return
		}
		sig := snapshotSignature(snap)
		if !force && sig == lastSig {
			if time.Since(lastPush) >= s.opts.KeepaliveInterval {
				_, _ = fmt.Fprintf(w, "event: heartbeat\ndata: {}\n\n")
				flusher.Flush()
				lastPush = time.Now()
			}
			return
		}
		b, err := json.Marshal(snap)
		if err != nil {
			return
		}
		lastSig = sig
		lastPush = time.Now()
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	sendSnapshot(true)

	poll := time.NewTicker(s.opts.PollInterval)
	defer poll.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-poll.C:
			sendSnapshot(false)
		}
	}
}
