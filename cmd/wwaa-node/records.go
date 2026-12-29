package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/node"
)

func findCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("find", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir, topic string
	var asJSON bool
	f.StringVar(&dir, "data", "", "data folder")
	f.StringVar(&topic, "topic", "", "topic to find")
	f.BoolVar(&asJSON, "json", false, "write JSON")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" || topic == "" {
		return errors.New("find needs -data DIR and -topic TOPIC")
	}
	const wait = node.FindTimeout + 5*time.Second
	b, _, err := ask(dir, http.MethodGet, "/find?topic="+url.QueryEscape(topic), nil, wait, func(n *node.Node) ([]byte, error) {
		result, err := n.FindTopic(context.Background(), topic)
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	})
	if err != nil {
		return err
	}
	var result map[string]any
	if err := json.Unmarshal(b, &result); err != nil {
		return fmt.Errorf("the search answer is unreadable; retry with a running node: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	for _, item := range result["items"].([]any) {
		fmt.Fprintf(out, "Listing: %v\n", item)
	}
	fmt.Fprintf(out, "Nodes asked: %v. Address groups: %v.\n", result["nodes_asked"], result["address_groups"])
	if result["report"] != "" {
		fmt.Fprintln(out, result["report"])
	}
	if result["incomplete"] == true {
		fmt.Fprintln(out, "The search was incomplete. More nodes may have the listing.")
	}
	return nil
}

func putCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("put", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	f.StringVar(&dir, "data", "", "data folder")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 || dir == "" {
		return errors.New("put needs -data DIR and a signed record or put body file")
	}
	b, err := os.ReadFile(f.Arg(0))
	if err != nil {
		return fmt.Errorf("the signed record cannot be read: %w", err)
	}
	answer, _, err := ask(dir, http.MethodPost, "/put", b, 15*time.Second, func(n *node.Node) ([]byte, error) {
		results, err := n.PutBytes(b)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"results": results})
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(out, strings.TrimSpace(string(answer)))
	var reply struct{ Results []struct{ Status string } }
	if err := json.Unmarshal(answer, &reply); err != nil {
		return fmt.Errorf("the answer cannot be read: %w", err)
	}
	refused := 0
	for _, r := range reply.Results {
		if r.Status == "refused" {
			refused++
		}
	}
	if refused > 0 {
		return fmt.Errorf("%d of %d records were refused; the results above give the reasons", refused, len(reply.Results))
	}
	return nil
}

func renewCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("renew", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir, key string
	f.StringVar(&dir, "data", "", "data folder")
	f.StringVar(&key, "identity-key", "", "offline identity key")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" || key == "" {
		return errors.New("renew needs -data DIR and -identity-key FILE")
	}
	text, err := os.ReadFile(key)
	if err != nil {
		return fmt.Errorf("identity.key cannot be read; restore the operator's copy: %w", err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(secret) != 32 {
		return errors.New("identity.key is not valid; use the 64-character hexadecimal key made by init")
	}
	answer, _, err := ask(dir, http.MethodPost, "/renew", secret, 15*time.Second, func(n *node.Node) ([]byte, error) {
		digest, err := n.Renew(secret)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"delegation": digest})
	})
	if err != nil {
		return err
	}
	var reply map[string]string
	if json.Unmarshal(answer, &reply) == nil && reply["delegation"] != "" {
		fmt.Fprintf(out, "New delegation: %s\n", reply["delegation"])
	} else {
		fmt.Fprintf(out, "New delegation: %s\n", strings.TrimSpace(string(answer)))
	}
	fmt.Fprintln(out, "The new working key is active now or at the next start.")
	return nil
}

func confirmCommand(args []string, out, errOut io.Writer, single bool) error {
	name := "confirm-clock"
	if single {
		name = "confirm-single"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	f.StringVar(&dir, "data", "", "data folder")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" {
		return fmt.Errorf("%s needs -data DIR", name)
	}
	confirm := (*node.Node).ConfirmClock
	if single {
		confirm = (*node.Node).ConfirmSingle
	}
	if _, _, err := ask(dir, http.MethodPost, "/"+name, nil, 15*time.Second, func(n *node.Node) ([]byte, error) { return nil, confirm(n) }); err != nil {
		return err
	}
	fmt.Fprintln(out, "The confirmation was stored.")
	return nil
}

func leaveCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("leave", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir string
	f.StringVar(&dir, "data", "", "data folder")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" {
		return errors.New("leave needs -data DIR")
	}
	_, online, err := ask(dir, http.MethodPost, "/leave", nil, 5*time.Second, func(n *node.Node) ([]byte, error) { return nil, n.LeaveOffline() })
	if err != nil {
		return err
	}
	if online {
		end := time.Now().Add(62 * time.Second)
		for {
			if _, err := os.Stat(dir + "/control.sock"); os.IsNotExist(err) {
				break
			}
			if time.Now().After(end) {
				return errors.New("leave is still publishing withdrawals; wait 60 seconds and inspect withdrawals.pack")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	fmt.Fprintln(out, "The node left and stopped.")
	if _, err := os.Stat(dir + "/withdrawals.pack"); err == nil {
		fmt.Fprintln(out, "Unfinished withdrawals are in withdrawals.pack. Anyone may offer that pack later.")
	}
	return nil
}

func versionCommand(out io.Writer) error {
	fmt.Fprintf(out, "wwaa-node %s\nGo version: %s\nWWAP Core draft digest: %s\nWWAP Mesh draft digest: %s\n", version, runtime.Version(), coreDraftDigest, meshDraftDigest)
	return nil
}
