package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/node"
)

const version = "0.1.2"
const coreDraftDigest = "shake256-512:c320c76bf597e0a7c8a6ff7138366501a74c58fb387b612042742295f701536fb1f3b3c857faa11852d35b3476c37d498dfa346ad3331027c85723fbc640884d"
const meshDraftDigest = "shake256-512:0676ffc1d8441d04ea34e072a93e0fde51d6a21e853356907d7bee640fddc2b0194912177f1b5245fc110d82608a260022673476ec4e699608dc825579182abb"

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "wwaa-node:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		return errors.New("choose a command: init, run, status, card, join, pack, take, find, put, renew, confirm-clock, confirm-single, leave, or version")
	}
	switch args[0] {
	case "init":
		return initCommand(args[1:], in, out, errOut)
	case "run":
		return runCommand(args[1:], out, errOut)
	case "status":
		return statusCommand(args[1:], out, errOut)
	case "card":
		return cardCommand(args[1:], out, errOut)
	case "join":
		return joinCommand(args[1:], out, errOut, false)
	case "take":
		return joinCommand(args[1:], out, errOut, true)
	case "pack":
		return packCommand(args[1:], out, errOut)
	case "find":
		return findCommand(args[1:], out, errOut)
	case "put":
		return putCommand(args[1:], out, errOut)
	case "renew":
		return renewCommand(args[1:], out, errOut)
	case "confirm-clock":
		return confirmCommand(args[1:], out, errOut, false)
	case "confirm-single":
		return confirmCommand(args[1:], out, errOut, true)
	case "leave":
		return leaveCommand(args[1:], out, errOut)
	case "version":
		if len(args) != 1 {
			return errors.New("version takes no options")
		}
		return versionCommand(out)
	default:
		return fmt.Errorf("command %q is not available; use wwaa-node version to check this program", args[0])
	}
}

type addressFlags []string

func (a *addressFlags) String() string { return strings.Join(*a, ",") }
func (a *addressFlags) Set(s string) error {
	*a = append(*a, s)
	return nil
}

func initCommand(args []string, in io.Reader, out, errOut io.Writer) error {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	f.SetOutput(errOut)
	var dir, listen, meshName, join, name string
	var addresses addressFlags
	var yes, carrier bool
	f.StringVar(&dir, "data", "", "data folder")
	f.StringVar(&listen, "listen", "", "IP address and port on which to listen")
	f.Var(&addresses, "address", "HTTPS address to publish; repeat for more than one")
	f.StringVar(&meshName, "mesh", "", "private mesh name")
	f.StringVar(&join, "join", "", "card or pack from which to join")
	f.StringVar(&name, "name", "", "operator name for this node")
	f.BoolVar(&carrier, "carrier", false, "enable outside carrier (off by default)")
	f.BoolVar(&yes, "yes", false, "confirm participation without reading standard input")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || dir == "" || listen == "" {
		return errors.New("init needs -data DIR and -listen IP:PORT; no identity was made")
	}
	if err := node.CheckFolder(dir); err != nil {
		return fmt.Errorf("%w; no identity was made", err)
	}
	if err := node.CheckListen(listen); err != nil {
		return err
	}
	if err := node.CheckAddresses(addresses); err != nil {
		return err
	}
	if meshName != "" && join != "" {
		return errors.New("choose -mesh or -join, not both; no identity was made")
	}
	var joinBytes []byte
	var err error
	if join != "" {
		meshName, joinBytes, err = node.JoinName(join)
		if err != nil {
			return err
		}
	}
	if meshName == "public" {
		return errors.New("the mesh name public is refused: this version follows a draft, and the public mesh does not exist yet")
	}
	if meshName == "" {
		meshName, err = privateMesh()
		if err != nil {
			return fmt.Errorf("a private mesh name cannot be made: %w", err)
		}
	}
	printConsent(out, listen, addresses, meshName)
	if carrier {
		fmt.Fprintln(out, "With the outside carrier on, everybody who has the node record can follow the node to each new address, and strangers in the outside network see the item.")
	}
	if !yes {
		fmt.Fprint(out, "Type yes to make this identity and join this mesh: ")
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && len(line) == 0 {
			return errors.New("participation was not confirmed; no identity was made")
		}
		if strings.TrimSpace(line) != "yes" {
			return errors.New("participation was not confirmed; no identity was made")
		}
	}
	cfg := node.FileConfig{Mesh: meshName, Listen: listen, Addresses: addresses, Name: name,
		MaxRecords: node.DefaultMaxRecords, MaxBytes: node.DefaultMaxBytes, QuestionsPerSecond: node.DefaultRate, Carrier: carrier}
	self, err := node.InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), cfg, joinBytes)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "The identity is ready.")
	fmt.Fprintf(out, "Identity: %s\n", self.ID)
	fmt.Fprintln(out, "Move identity.key and identity-next.key to a place that is not on this machine.")
	fmt.Fprintln(out, "The node runs without those two files.")
	return nil
}

func privateMesh() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func printConsent(out io.Writer, listen string, addresses []string, meshName string) {
	fmt.Fprintln(out, "This experimental node follows a draft standard and is for test meshes only.")
	fmt.Fprintf(out, "It will listen on %s and use storage, network traffic, and processor time.\n", listen)
	fmt.Fprintf(out, "It will take part only in mesh %s.\n", meshName)
	if len(addresses) == 0 {
		fmt.Fprintln(out, "It will publish no address and will take part as a client only.")
	} else {
		fmt.Fprintf(out, "It will reveal its identity and these addresses: %s.\n", strings.Join(addresses, ", "))
	}
	fmt.Fprintln(out, "It will reveal signed node records and offered records to that mesh.")
	fmt.Fprintln(out, "Laws about hosting, encryption, radio, and circumvention differ between countries.")
}
