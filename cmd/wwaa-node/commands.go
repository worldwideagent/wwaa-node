package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/node"
)

func runCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	var events bool
	f.StringVar(&dir, "data", "", "data folder")
	f.BoolVar(&events, "events", false, "write JSON-lines event logs instead of plain text")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" {
		return errors.New("run needs -data DIR")
	}
	n, err := open(dir, events, out)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		n.Close()
	}()
	return n.Run()
}

func statusCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("status", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	var asJSON bool
	f.StringVar(&dir, "data", "", "data folder")
	f.BoolVar(&asJSON, "json", false, "write JSON")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" {
		return errors.New("status needs -data DIR")
	}
	b, _, err := ask(dir, http.MethodGet, "/status", nil, 5*time.Second, func(n *node.Node) ([]byte, error) {
		s := n.Status()
		s["state"], s["reasons"] = "off", []string{}
		return json.Marshal(s)
	})
	if err != nil {
		return err
	}
	var status map[string]any
	if err := json.Unmarshal(b, &status); err != nil {
		return fmt.Errorf("the running node returned an unreadable status; restart it: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	printStatus(out, status)
	return nil
}

func printStatus(out io.Writer, s map[string]any) {
	fmt.Fprintf(out, "State: %v%s\n", s["state"], inBrackets(s["reasons"]))
	fmt.Fprintf(out, "Identity: %v\n", s["id"])
	fmt.Fprintf(out, "Region: %v\n", s["region"])
	fmt.Fprintf(out, "Delegation ends: %v\n", s["delegation_ends"])
	relays, _ := s["reservations"].([]any)
	if s["publishes_address"] == true {
		fmt.Fprintf(out, "Published addresses: %s\n", inWords(s["addresses"]))
	} else if len(relays) == 0 {
		fmt.Fprintln(out, "No address is published. This node takes part as a client and helps nobody to find it.")
	}
	eachObject(s["reservations"], func(x map[string]any) {
		fmt.Fprintf(out, "Others reach this node through the relay %v, for now until %v\n", x["address"], x["until"])
	})
	if s["relay"] != nil {
		fmt.Fprintf(out, "This node is a relay: %s\n", inWords(s["relay"]))
	}
	if s["somebody_reached"] == true {
		fmt.Fprintf(out, "Somebody reached this node: yes (last at %v)\n", s["reached"])
	} else {
		fmt.Fprintln(out, "Somebody reached this node: no")
	}
	fmt.Fprintf(out, "Storage: %s\n", inWords(s["storage"]))
	ownList, _ := s["own"].([]any)
	foreignList, _ := s["foreign"].([]any)
	fmt.Fprintf(out, "Publishing: %d own, %d of others\n", len(ownList), len(foreignList))
	fmt.Fprintf(out, "Traffic: %s\n", inWords(s["counters"]))
	fmt.Fprintf(out, "Held by type: %s\n", inWords(s["held"]))
	fmt.Fprintln(out, "Held by type, size and issuer:")
	eachObject(s["held_by_issuer"], func(x map[string]any) {
		fmt.Fprintf(out, "  %v: %s, %s bytes, issuer %v\n", x["type"], inWords(x["records"]), inWords(x["bytes"]), x["issuer"])
	})
	fmt.Fprintln(out, "Contacts:")
	eachObject(s["peers"], func(x map[string]any) {
		if name := strings.TrimSpace(fmt.Sprint(x["name"])); name != "" && name != "<nil>" {
			fmt.Fprintf(out, "  %s (%v) at %v, since %v, identity %v\n", name, x["state"], x["addr"], x["since"], x["id"])
		} else {
			fmt.Fprintf(out, "  (%v) at %v, since %v, identity %v\n", x["state"], x["addr"], x["since"], x["id"])
		}
	})
	fmt.Fprintln(out, "Unavailable roles: directory, mailbox, keeper, witness. Local discovery, outside carriers, and the ledger are unavailable.")
	if warnings, ok := s["warnings"].([]any); ok {
		for _, warning := range warnings {
			fmt.Fprintf(out, "Warning: %v\n", warning)
		}
	}
}

// eachObject calls do for each object of a list.
func eachObject(list any, do func(map[string]any)) {
	all, _ := list.([]any)
	for _, x := range all {
		if m, ok := x.(map[string]any); ok {
			do(m)
		}
	}
}

func inBrackets(list any) string {
	if words := inWords(list); words != "none" {
		return " (" + words + ")"
	}
	return ""
}

// inWords writes a value of the status for a person to read.
func inWords(v any) string {
	var parts []string
	switch v := v.(type) {
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case []any:
		for _, x := range v {
			parts = append(parts, inWords(x))
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			parts = append(parts, strings.ReplaceAll(strings.TrimPrefix(k, "node."), "_", " ")+" "+inWords(v[k]))
		}
	case nil:
	default:
		return fmt.Sprint(v)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func cardCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("card", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir, output string
	f.StringVar(&dir, "data", "", "data folder")
	f.StringVar(&output, "out", "", "output file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" {
		return errors.New("card needs -data DIR")
	}
	b, _, err := ask(dir, http.MethodGet, "/card", nil, 5*time.Second, (*node.Node).Card)
	if err != nil {
		return err
	}
	if output != "" {
		if err := os.WriteFile(output, append(b, '\n'), 0o644); err != nil {
			return fmt.Errorf("the card cannot be written; choose another output file: %w", err)
		}
	} else {
		fmt.Fprintln(out, string(b))
	}
	fmt.Fprintln(errOut, "A card is as trustworthy as whoever handed it over.") // not into a card that goes to a file
	return nil
}

func joinCommand(args []string, out, errOut io.Writer, take bool) error {
	name := "join"
	if take {
		name = "take"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	f.StringVar(&dir, "data", "", "data folder")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 || dir == "" {
		return fmt.Errorf("%s needs -data DIR and a card or pack file", name)
	}
	b, err := os.ReadFile(f.Arg(0))
	if err != nil {
		return fmt.Errorf("the input file cannot be read: %w", err)
	}
	path := "/join"
	if take {
		path = "/take"
	}
	answer, _, err := ask(dir, http.MethodPost, path, b, 30*time.Second, func(n *node.Node) ([]byte, error) { return nil, n.Join(b) })
	if err != nil {
		return err
	}
	status, err := node.PackStatus(b)
	if err != nil {
		return err
	}
	if len(answer) > 0 {
		var reply map[string]any
		if json.Unmarshal(answer, &reply) == nil && reply["status"] != nil {
			status = fmt.Sprint(reply["status"])
		}
	}
	fmt.Fprintf(out, "The input was read. Pack status: %s. New contacts will be tried now if the node is running, or when it starts.\n", status)
	return nil
}

func packCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("pack", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir, output string
	f.StringVar(&dir, "data", "", "data folder")
	f.StringVar(&output, "out", "", "output file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" || output == "" {
		return errors.New("pack needs -data DIR and -out FILE")
	}
	b, _, err := ask(dir, http.MethodGet, "/pack", nil, 10*time.Second, (*node.Node).Pack)
	if err != nil {
		return err
	}
	if err := os.WriteFile(output, b, 0o644); err != nil {
		return fmt.Errorf("the pack cannot be written; choose another output file: %w", err)
	}
	fmt.Fprintf(out, "Wrote %d bytes to %s.\n", len(b), output)
	return nil
}

// patience is how long a command waits for a node that is starting or stopping.
const patience = 15 * time.Second

// open takes the data folder. Another command may have it for a moment.
func open(dir string, events bool, out io.Writer) (*node.Node, error) {
	for end := time.Now().Add(patience); ; time.Sleep(200 * time.Millisecond) {
		n, err := node.OpenReal(dir, events, out)
		if !errors.Is(err, node.ErrInUse) || time.Now().After(end) {
			return n, err
		}
		if c, err := net.DialTimeout("unix", filepath.Join(dir, "control.sock"), time.Second); err == nil {
			_ = c.Close()
			return nil, errors.New("a node is already running with this data folder")
		}
	}
}

// ask gives a command to the running node. When none runs, it opens the folder and does the work itself. A node that is
// starting has the folder and no socket yet, so this asks again until one of the two works.
func ask(dir, method, path string, body []byte, timeout time.Duration, stopped func(*node.Node) ([]byte, error)) (b []byte, online bool, err error) {
	for end := time.Now().Add(patience); ; time.Sleep(200 * time.Millisecond) {
		if b, online, err = callControl(dir, method, path, body, timeout); online || err != nil {
			return b, online, err
		}
		n, err := node.OpenReal(dir, false, io.Discard)
		if errors.Is(err, node.ErrInUse) && time.Now().Before(end) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		defer n.Close()
		b, err = stopped(n)
		return b, false, err
	}
}

func callControl(dir, method, path string, body []byte, timeout time.Duration) ([]byte, bool, error) {
	socket := filepath.Join(dir, "control.sock")
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	client := &http.Client{Transport: transport, Timeout: timeout}
	req, err := http.NewRequest(method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := client.Do(req)
	transport.CloseIdleConnections()
	if op := (*net.OpError)(nil); errors.As(err, &op) && op.Op == "dial" {
		return nil, false, nil // no node runs
	}
	if err != nil {
		return nil, true, errors.New("the running node did not answer in time; look at its output and try again")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<26))
	if err != nil {
		return nil, true, fmt.Errorf("the running node did not give a complete answer; retry the command: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, true, fmt.Errorf("the running node refused the request: %s", strings.TrimSpace(string(b)))
	}
	return b, true, nil
}
