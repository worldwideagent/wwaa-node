package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	DefaultMaxRecords = 100000
	DefaultMaxBytes   = int64(2 << 30)
	DefaultRate       = 20.0
)

// FileConfig is the durable operator configuration of a real node.
type FileConfig struct {
	Mesh               string   `json:"mesh"`
	Listen             string   `json:"listen"`
	Addresses          []string `json:"addresses"`
	Name               string   `json:"name,omitempty"`
	MaxRecords         int      `json:"max_records"`
	MaxBytes           int64    `json:"max_bytes"`
	QuestionsPerSecond float64  `json:"questions_per_second"`
	Carrier            bool     `json:"carrier,omitempty"`
	CarrierRelay       string   `json:"carrier_relay,omitempty"`
}

func SaveConfig(dir string, c FileConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "config.json"), append(b, '\n'))
}

func LoadConfig(dir string) (FileConfig, error) {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return FileConfig{}, fmt.Errorf("config.json cannot be read; run init in this folder first: %w", err)
	}
	var c FileConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return FileConfig{}, fmt.Errorf("config.json is damaged; correct it before starting the node: %w", err)
	}
	if c.Mesh == "public" {
		return FileConfig{}, fmt.Errorf("the mesh name public is refused: this version follows a draft, and the public mesh does not exist yet")
	}
	if c.Mesh == "" || c.Listen == "" || c.MaxRecords < 1 || c.MaxBytes < 1 || c.QuestionsPerSecond <= 0 {
		return FileConfig{}, fmt.Errorf("config.json has a missing or invalid limit, mesh, or listen address; correct it before starting the node")
	}
	if _, err := listenAddress(c.Listen); err != nil {
		return FileConfig{}, err
	}
	if err := CheckAddresses(c.Addresses); err != nil {
		return FileConfig{}, err
	}
	if c.CarrierRelay != "" {
		u, err := url.Parse(c.CarrierRelay)
		if len(c.CarrierRelay) > 512 || err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return FileConfig{}, fmt.Errorf("carrier_relay must be an HTTPS origin or path without credentials, query, or fragment")
		}
	}
	return c, nil
}

func (c FileConfig) NodeConfig(dir string, events bool, out io.Writer) Config {
	return Config{Name: c.Name, Mesh: c.Mesh, Dir: dir, Listen: c.Listen, Addresses: c.Addresses, Suite: "slh-dsa-shake-128s",
		Final: true, Real: true, BootWait: true, Speed: 1, Unlisted: len(c.Addresses) == 0, // nobody can reach it, so nobody has to find it (MSH-008)
		Rate: c.QuestionsPerSecond, MaxRecords: c.MaxRecords, MaxBytes: c.MaxBytes,
		Carrier: c.Carrier, CarrierRelay: c.CarrierRelay, Hedge: 300, Events: events, Out: out}
}

// JoinName reads only the mesh name. Init stores the original file for the first run.
func JoinName(name string) (string, []byte, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return "", nil, fmt.Errorf("the card or pack cannot be read: %w", err)
	}
	if r, err := foreignRecord(nil, "join/card", "operator", b, "wwap.card"); err == nil {
		return r.Str("mesh"), b, nil
	}
	var puts []mesh.Put
	if foreign(nil, "join/pack", "operator", b, false, func() { puts, _, _, err = mesh.ReadPack(b) }) {
		err = wwap.Refuse(wwap.Malformed, "the pack panicked its reader")
	}
	if err != nil {
		return "", nil, fmt.Errorf("the file is neither a valid card nor a readable pack; ask for another copy: %w", err)
	}
	for _, p := range puts {
		for _, o := range p.Records {
			if r, err := foreignCheck(nil, "join/record", "operator", o, "wwap.card"); err == nil {
				return r.Str("mesh"), b, nil
			}
		}
	}
	return "", nil, fmt.Errorf("the pack has no card; ask for a joining card or pack")
}

func SaveJoin(dir string, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return writeFile(filepath.Join(dir, "join.wwap"), b)
}

// joinSaved takes the card of init at each start until the node has met somebody. Later its contacts are the way in,
// and the card has an end.
func (n *Node) joinSaved() error {
	name := filepath.Join(n.cfg.Dir, "join.wwap")
	n.mu.Lock()
	met := len(n.table.Contacts())+len(n.table.Former()) > 0
	n.mu.Unlock()
	if met {
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	b, err := os.ReadFile(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return n.takePackOrCard(b)
}

func (n *Node) takePackOrCard(b []byte) error {
	if r, err := foreignRecord(n, "take/card", "operator", b, "wwap.card"); err == nil {
		puts, err := mesh.FillPuts([]obj{r.Obj}, nil, func([]string) obj { return emptyEvidence() })
		if err != nil {
			return err
		}
		var out bytes.Buffer
		if err := mesh.WritePack(&out, puts, nil); err != nil {
			return err
		}
		return n.takePack(out.Bytes())
	}
	return n.takePack(b)
}

func keyReminder(dir string, now time.Time) string {
	for _, name := range []string{"identity.key", "identity-next.key"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && now.Sub(st.ModTime()) >= 24*time.Hour {
			return "Move identity.key and identity-next.key to storage that is not on this machine. The node does not need them to run."
		}
	}
	return ""
}
