package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// FindTimeout bounds a search on the control socket. Allow the node to
// return verified items and the incomplete flag before the client gives up.
const FindTimeout = time.Minute

// ControlSocket serves the local-only Unix control socket (mode 0600) in the data folder.
func (n *Node) ControlSocket() error {
	if !n.cfg.Real {
		return fmt.Errorf("the Unix control socket is only for a real node")
	}
	if err := CheckFolder(n.cfg.Dir); err != nil {
		return err
	}
	name := filepath.Join(n.cfg.Dir, "control.sock")
	if conn, err := net.DialTimeout("unix", name, 100*time.Millisecond); err == nil {
		_ = conn.Close()
		return fmt.Errorf("another node is using this data folder; stop it before starting again")
	}
	if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("the old control socket cannot be removed: %w", err)
	}
	l, err := net.Listen("unix", name)
	if err != nil {
		return fmt.Errorf("the control socket cannot be opened: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = l.Close()
		return fmt.Errorf("the control socket permissions cannot be set: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, n.status()) })
	mux.HandleFunc("GET /card", func(w http.ResponseWriter, _ *http.Request) {
		b, err := n.Card()
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /pack", func(w http.ResponseWriter, _ *http.Request) {
		b, err := n.pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	join := func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<26))
		status := ""
		if err == nil {
			status, err = PackStatus(b)
		}
		if err == nil {
			err = n.takePackOrCard(b)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := n.save(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, obj{"ok": true, "status": status})
	}
	mux.HandleFunc("POST /join", join)
	mux.HandleFunc("POST /take", join)
	mux.HandleFunc("GET /find", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), FindTimeout)
		defer cancel()
		result, err := n.FindTopic(ctx, r.URL.Query().Get("topic"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, result)
	})
	mux.HandleFunc("POST /put", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wwap.MaxMessageBytes))
		if err == nil {
			var results []any
			results, err = n.PutBytes(b)
			if err == nil {
				writeJSON(w, obj{"results": results})
				return
			}
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
	})
	mux.HandleFunc("POST /decide", func(w http.ResponseWriter, r *http.Request) {
		var c Choice
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err == nil {
			err = json.Unmarshal(b, &c)
		}
		if err == nil {
			var result []Choice
			result, err = n.Decide(c)
			if err == nil {
				writeJSON(w, result)
				return
			}
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
	})
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, r *http.Request) {
		secret, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 33))
		if err == nil && len(secret) != 32 {
			err = fmt.Errorf("identity.key must contain a 32-byte secret")
		}
		var digest string
		if err == nil {
			digest, err = n.Renew(secret)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, obj{"delegation": digest})
	})
	mux.HandleFunc("POST /confirm-clock", func(w http.ResponseWriter, _ *http.Request) {
		if err := n.ConfirmClock(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, obj{"ok": true})
	})
	mux.HandleFunc("POST /confirm-single", func(w http.ResponseWriter, _ *http.Request) {
		if err := n.ConfirmSingle(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, obj{"ok": true})
	})
	mux.HandleFunc("POST /leave", func(w http.ResponseWriter, _ *http.Request) {
		n.startTask(n.leave)
		writeJSON(w, obj{"ok": true})
	})
	srv := &http.Server{Handler: n.trackHTTP(mux), ReadHeaderTimeout: 5 * time.Second, BaseContext: func(net.Listener) context.Context { return n.ctx }}
	n.closeMu.Lock()
	if n.closing {
		n.closeMu.Unlock()
		_ = l.Close()
		_ = os.Remove(name)
		return errClosing
	}
	n.control, n.controlSrv = l, srv
	n.tasks.Add(1)
	n.closeMu.Unlock()
	go func() {
		defer n.tasks.Done()
		_ = srv.Serve(l)
	}()
	return nil
}
