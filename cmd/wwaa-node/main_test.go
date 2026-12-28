package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

var testBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wwaa-node-test-")
	if err != nil {
		panic(err)
	}
	testBinary = filepath.Join(dir, "wwaa-node")
	build := exec.Command("go", "build", "-o", testBinary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build wwaa-node: %v\n%s", err, out))
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type realProcess struct {
	dir    string
	listen string
	cmd    *exec.Cmd
	log    *lockedLog
	done   chan error
}

func freeListen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func command(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(testBinary, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func mustCommand(t *testing.T, args ...string) string {
	t.Helper()
	out, err := command(t, "", args...)
	if err != nil {
		t.Fatalf("wwaa-node %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// folder makes a folder with a short path. t.TempDir has the name of the test in it, which can be too long for macOS.
func folder(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func makeNode(t *testing.T, root, name, meshName, join string) *realProcess {
	t.Helper()
	dir := filepath.Join(root, name)
	listen := freeListen(t)
	args := []string{"init", "-data", dir, "-listen", listen, "-address", "https://" + listen, "-yes"}
	if join != "" {
		args = append(args, "-join", join)
	} else {
		args = append(args, "-mesh", meshName)
	}
	mustCommand(t, args...)
	return &realProcess{dir: dir, listen: listen}
}

func (n *realProcess) start(t *testing.T) {
	t.Helper()
	n.log = &lockedLog{}
	n.cmd = exec.Command(testBinary, "run", "-data", n.dir)
	n.cmd.Stdout, n.cmd.Stderr = n.log, n.log
	if err := n.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	n.done = make(chan error, 1)
	go func() { n.done <- n.cmd.Wait() }()
	waitFor(t, 10*time.Second, func() bool {
		s, err := statusOf(n.dir)
		return err == nil && s["state"] != "off"
	})
}

func (n *realProcess) stop(t *testing.T) {
	t.Helper()
	if n.cmd == nil {
		return
	}
	if err := n.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-n.done:
		if err != nil {
			t.Fatalf("run stopped with %v\n%s", err, n.log.String())
		}
	case <-time.After(5 * time.Second):
		_ = n.cmd.Process.Kill()
		t.Fatalf("run did not stop after SIGTERM\n%s", n.log.String())
	}
	n.cmd = nil
}

func statusOf(dir string) (map[string]any, error) {
	cmd := exec.Command(testBinary, "status", "-data", dir, "-json")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, out.String())
	}
	var status map[string]any
	err := json.Unmarshal(out.Bytes(), &status)
	return status, err
}

func mustStatus(t *testing.T, dir string) map[string]any {
	t.Helper()
	s, err := statusOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func waitFor(t *testing.T, limit time.Duration, condition func() bool) {
	t.Helper()
	end := time.Now().Add(limit)
	for {
		if condition() {
			return
		}
		if time.Now().After(end) {
			t.Fatal("condition was not reached within ", limit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func contacts(s map[string]any) int { return len(s["peers"].([]any)) }

func TestRealProcesses(t *testing.T) {
	t.Parallel()
	root := folder(t)
	meshName := strings.Repeat("a", 32)
	a := makeNode(t, root, "a", meshName, "")
	a.start(t)
	defer a.stop(t)
	card := filepath.Join(root, "a.card")
	mustCommand(t, "card", "-data", a.dir, "-out", card)
	b := makeNode(t, root, "b", "", card)
	c := makeNode(t, root, "c", "", card)
	b.start(t)
	defer b.stop(t)
	c.start(t)
	defer c.stop(t)

	waitFor(t, 15*time.Second, func() bool {
		for _, n := range []*realProcess{a, b, c} {
			s, err := statusOf(n.dir)
			if err != nil || contacts(s) == 0 {
				return false
			}
		}
		return true
	})
	if mode := fileMode(t, filepath.Join(a.dir, "control.sock")); mode != 0o600 {
		t.Fatalf("control socket mode %o", mode)
	}

	waitFor(t, 30*time.Second, func() bool { return contacts(mustStatus(t, a.dir)) == 2 }) // a publishes to the nodes that it knows
	idA := mustStatus(t, a.dir)["id"].(string)
	listing, putBody := signedListing(t, idA)
	putFile := filepath.Join(root, "listing.json")
	if err := os.WriteFile(putFile, putBody, 0o600); err != nil {
		t.Fatal(err)
	}
	mustCommand(t, "put", "-data", a.dir, putFile)
	findArgs := []string{"find", "-data", b.dir, "-topic", "/integration/test", "-json"}
	waitFor(t, 12*time.Second, func() bool {
		out, err := command(t, "", findArgs...)
		return err == nil && strings.Contains(out, listing.Digest())
	})

	// Node a publishes the record at once. With copying alone it would reach the others an hour later (MSH-036).
	for _, n := range []*realProcess{b, c} {
		waitFor(t, 15*time.Second, func() bool { return strings.Contains(fmt.Sprint(mustStatus(t, n.dir)["held"]), "wwap.listing") })
	}
	before := mustStatus(t, b.dir)
	b.stop(t)
	stopped := mustStatus(t, b.dir)
	if stopped["id"] != before["id"] || contacts(stopped) == 0 || !strings.Contains(fmt.Sprint(stopped["held"]), "wwap.listing") {
		t.Fatalf("restart state was not kept: %v", stopped)
	}
	b.start(t)
	waitFor(t, 8*time.Second, func() bool { return contacts(mustStatus(t, b.dir)) > 0 })

	oldDelegation := delegationDigest(t, b.dir)
	mustCommand(t, "renew", "-data", b.dir, "-identity-key", filepath.Join(b.dir, "identity.key"))
	newDelegation := delegationDigest(t, b.dir)
	if newDelegation == oldDelegation {
		t.Fatal("renew kept the old delegation")
	}
	waitFor(t, 10*time.Second, func() bool { return packHasDelegation(t, a.dir, newDelegation) })
	key := workingKeyID(t, b.dir)
	waitFor(t, 10*time.Second, func() bool {
		return packHasRecord(t, a.dir, func(r *wwap.Record) bool {
			return r.Type == "wwap.node" && r.Str("issuer") == before["id"] && r.Arr("signatures")[0].(map[string]any)["key_id"] == key
		})
	})

	c.stop(t)
	idC := mustStatus(t, c.dir)["id"].(string)
	for _, name := range []string{"identity.key", "identity-next.key"} {
		if err := os.Remove(filepath.Join(c.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	c.start(t)
	if mustStatus(t, c.dir)["id"] != idC {
		t.Fatal("identity changed after the offline keys were removed")
	}
	mustCommand(t, "leave", "-data", c.dir)
	select {
	case <-c.done:
		c.cmd = nil
	case <-time.After(5 * time.Second):
		t.Fatal("the leaving process did not stop")
	}
	if state := mustStatus(t, c.dir)["state"]; state != "off" {
		t.Fatalf("leave state %v", state)
	}
	waitFor(t, 10*time.Second, func() bool { return packHasWithdrawal(t, a.dir, idC) })

	for _, name := range []string{"identity.key", "identity-next.key", "working.key", "tls.key"} {
		if mode := fileMode(t, filepath.Join(a.dir, name)); mode != 0o600 {
			t.Errorf("%s mode %o", name, mode)
		}
	}
	if mode := fileMode(t, a.dir); mode != 0o700 {
		t.Errorf("data folder mode %o", mode)
	}
	secret, err := os.ReadFile(filepath.Join(a.dir, "identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	log := a.log.String()
	if strings.Contains(log, strings.TrimSpace(string(secret))) || strings.Contains(log, b.listen) {
		t.Fatalf("log contains a secret or the asker address:\n%s", log)
	}
	if strings.Contains(log, "/lab/") {
		t.Fatal("real node published a lab listing")
	}
}

func TestInitRefusals(t *testing.T) {
	root := folder(t)
	dir := filepath.Join(root, "node")
	out, err := command(t, "", "init", "-data", dir, "-listen", "127.0.0.1:0", "-mesh", "public", "-yes")
	if err == nil || !strings.Contains(out, "public mesh does not exist") || pathExists(dir) {
		t.Fatalf("public init: %v %s", err, out)
	}
	out, err = command(t, "", "init", "-data", dir, "-listen", "127.0.0.1:0")
	if err == nil || pathExists(dir) {
		t.Fatalf("missing yes: %v %s", err, out)
	}
	long := filepath.Join(root, strings.Repeat("x", 100))
	out, err = command(t, "", "init", "-data", long, "-listen", "127.0.0.1:0", "-yes")
	if err == nil || !strings.Contains(out, "choose a folder with a shorter path") || pathExists(long) {
		t.Fatalf("init with a long path: %v %s", err, out)
	}
	mustCommand(t, "init", "-data", dir, "-listen", "127.0.0.1:0", "-yes")
	first, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, err = command(t, "", "init", "-data", dir, "-listen", "127.0.0.1:0", "-yes")
	second, _ := os.ReadFile(filepath.Join(dir, "self.json"))
	if err == nil || !bytes.Equal(first, second) {
		t.Fatalf("second init: %v %s", err, out)
	}
}

// Two processes on one data folder once destroyed the store of a node that was just starting.
func TestOneProcessForEachFolder(t *testing.T) {
	a := makeNode(t, folder(t), "a", strings.Repeat("b", 32), "")
	for range 3 {
		var wait sync.WaitGroup
		for range 4 {
			wait.Go(func() {
				for range 3 {
					if out, err := command(t, "", "status", "-data", a.dir, "-json"); err != nil {
						t.Errorf("status during a start: %v\n%s", err, out)
					}
				}
			})
		}
		a.start(t)
		wait.Wait()
		if out, err := command(t, "", "run", "-data", a.dir); err == nil || !strings.Contains(out, "already running") {
			t.Fatalf("second run: %v %s", err, out)
		}
		card := filepath.Join(folder(t), "card")
		mustCommand(t, "card", "-data", a.dir, "-out", card)
		id := mustStatus(t, a.dir)["id"].(string)
		if !packHasRecord(t, a.dir, func(r *wwap.Record) bool { return r.Type == "wwap.node" && r.Str("issuer") == id }) {
			t.Fatal("the node cannot read its own record")
		}
		a.stop(t)
	}
}

// A computer can stop at any moment while renew changes the key and the delegation.
func TestRenewInterrupted(t *testing.T) {
	a := makeNode(t, folder(t), "a", strings.Repeat("c", 32), "")
	id := mustStatus(t, a.dir)["id"]
	work, next := filepath.Join(a.dir, "working.key"), filepath.Join(a.dir, "working-next.key")
	read := func(name string) []byte {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := read(work)
	write(next, []byte(strings.Repeat("1f", 32)+"\n")) // stopped before the delegation was stored
	if mustStatus(t, a.dir)["id"] != id || !bytes.Equal(read(work), old) {
		t.Fatal("a new key without a delegation was used")
	}
	mustCommand(t, "renew", "-data", a.dir, "-identity-key", filepath.Join(a.dir, "identity.key"))
	fresh := read(work)
	if bytes.Equal(fresh, old) || pathExists(next) {
		t.Fatal("renew did not change the working key")
	}
	write(next, fresh) // stopped after the delegation was stored
	write(work, old)
	if mustStatus(t, a.dir)["id"] != id || !bytes.Equal(read(work), fresh) || pathExists(next) {
		t.Fatal("the change of the key was not finished")
	}
	write(work, old) // a key that belongs to no delegation
	if out, err := command(t, "", "status", "-data", a.dir); err == nil || !strings.Contains(out, "does not match") {
		t.Fatalf("a foreign key was used: %v %s", err, out)
	}
}

// Without -out a card is alone on the standard output, so that it can go into a file.
func TestCardOnStandardOutput(t *testing.T) {
	a := makeNode(t, folder(t), "a", strings.Repeat("d", 32), "")
	cmd := exec.Command(testBinary, "card", "-data", a.dir)
	var out, note bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &note
	if err := cmd.Run(); err != nil {
		t.Fatal(err, note.String())
	}
	if _, err := wwap.ParseRecord(bytes.TrimSpace(out.Bytes()), "wwap.card"); err != nil {
		t.Fatalf("no card on the standard output: %v\n%s", err, out.String())
	}
	if !strings.Contains(note.String(), "as trustworthy as") {
		t.Fatalf("the warning is missing: %s", note.String())
	}
}

// A node outlives the card that it joined with. A damaged or old card must not stop it either.
func TestStartWithAnOldCard(t *testing.T) {
	root := folder(t)
	a := makeNode(t, root, "a", strings.Repeat("e", 32), "")
	a.start(t)
	defer a.stop(t)
	card := filepath.Join(root, "a.card")
	mustCommand(t, "card", "-data", a.dir, "-out", card)
	b := makeNode(t, root, "b", "", card)
	saved := filepath.Join(b.dir, "join.wwap")
	b.start(t)
	waitFor(t, 20*time.Second, func() bool { return contacts(mustStatus(t, b.dir)) > 0 })
	b.stop(t)
	b.start(t)
	if pathExists(saved) {
		t.Fatal("the card is read again although the node has a contact")
	}
	b.stop(t)
	c := makeNode(t, root, "c", "", card)
	if err := os.WriteFile(filepath.Join(c.dir, "join.wwap"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.start(t)
	c.stop(t)
	if !strings.Contains(c.log.String(), "cannot be used") {
		t.Fatalf("no warning about the damaged card: %s", c.log.String())
	}
}

func workingKeyID(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Delegation struct {
			Key struct {
				ID string `json:"key_id"`
			} `json:"key"`
			Purposes []string `json:"purposes"`
		} `json:"delegation"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Delegation.Key.ID == "" {
		t.Fatal("self.json has no working key", err)
	}
	if fmt.Sprint(f.Delegation.Purposes) != "[ask mesh]" {
		t.Fatalf("the working key may do too much: %v", f.Delegation.Purposes)
	}
	return f.Delegation.Key.ID
}

func pathExists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func fileMode(t *testing.T, name string) os.FileMode {
	t.Helper()
	st, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

type testSigner struct {
	key  *mldsa.PrivateKey
	id   string
	pub  []byte
	name string
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	return &testSigner{key: key, id: wwap.KeyID("ml-dsa-65", pub), pub: pub}
}

func (s *testSigner) keyObject() map[string]any {
	return map[string]any{"key_id": s.id, "suite": "ml-dsa-65", "public_key": base64.RawURLEncoding.EncodeToString(s.pub)}
}

func (s *testSigner) sign(t *testing.T, record map[string]any) *wwap.Record {
	t.Helper()
	delete(record, "signatures")
	p, err := wwap.SignedBytes(fmt.Sprintf("%v/%v", record["type"], record["version"]), record)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := s.key.SignDeterministic(p, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	record["signatures"] = []any{map[string]any{"suite": "ml-dsa-65", "key_id": s.id, "value": base64.RawURLEncoding.EncodeToString(signature)}}
	r, err := wwap.CheckRecord(record, record["type"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func signedListing(t *testing.T, nodeID string) (*wwap.Record, []byte) {
	t.Helper()
	root, work := newTestSigner(t), newTestSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	instant := wwap.FormatInstant(now)
	identity := root.sign(t, map[string]any{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil,
		"keys": []any{root.keyObject()}, "threshold": int64(1), "next": nil, "nonce": hex.EncodeToString(randomTestBytes(t, 16)), "issued_at": instant})
	delegation := root.sign(t, map[string]any{"type": "wwap.delegation", "version": int64(1), "delegation_id": hex.EncodeToString(randomTestBytes(t, 16)),
		"identity": identity.Digest(), "identity_sequence": "0", "key": work.keyObject(), "purposes": []any{"offer"}, "limits": []any{},
		"not_before": wwap.FormatInstant(now.Add(-time.Minute)), "expires_at": wwap.FormatInstant(now.Add(30 * 24 * time.Hour))})
	listing := work.sign(t, map[string]any{"type": "wwap.listing", "version": int64(1), "issuer": identity.Digest(), "listing_id": "integration",
		"revision": fmt.Sprint(now.Unix()), "topics": []any{"/integration/test"}, "kind": "answer", "title": "Integration listing", "summary": "",
		"nodes": []any{nodeID}, "manifest": nil, "price": nil, "payment": []any{}, "availability": "open", "languages": []any{}, "places": []any{},
		"evidence": []any{}, "facts": map[string]any{}, "withdrawn": false, "issued_at": instant, "expires_at": wwap.FormatInstant(now.Add(90 * 24 * time.Hour))})
	body := map[string]any{"evidence": map[string]any{"identity_records": []any{identity.Obj}, "delegations": []any{delegation.Obj}, "revocations": []any{}},
		"records": []any{listing.Obj}, "objects": []any{}, "receipt": false}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return listing, b
}

func randomTestBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func delegationDigest(t *testing.T, dir string) string {
	t.Helper()
	var file struct {
		Delegation json.RawMessage `json:"delegation"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err == nil {
		err = json.Unmarshal(b, &file)
	}
	if err != nil {
		t.Fatal(err)
	}
	r, err := wwap.ParseRecord(file.Delegation, "wwap.delegation")
	if err != nil {
		t.Fatal(err)
	}
	return r.Digest()
}

func packHasDelegation(t *testing.T, dir, digest string) bool {
	t.Helper()
	pack := filepath.Join(folder(t), "current.wwap")
	if _, err := command(t, "", "pack", "-data", dir, "-out", pack); err != nil {
		return false
	}
	b, err := os.ReadFile(pack)
	if err != nil {
		return false
	}
	puts, _, _, err := mesh.ReadPack(b)
	if err != nil {
		return false
	}
	for _, p := range puts {
		delegations, _ := p.Evidence["delegations"].([]any)
		for _, o := range delegations {
			r, err := wwap.CheckRecord(o, "wwap.delegation")
			if err == nil && r.Digest() == digest {
				return true
			}
		}
	}
	return false
}

func packHasWithdrawal(t *testing.T, dir, issuer string) bool {
	t.Helper()
	return packHasRecord(t, dir, func(r *wwap.Record) bool {
		return r.Type == "wwap.node" && r.Str("issuer") == issuer && r.Obj["withdrawn"] == true
	})
}

func packHasRecord(t *testing.T, dir string, wanted func(*wwap.Record) bool) bool {
	t.Helper()
	pack := filepath.Join(folder(t), "current.wwap")
	if _, err := command(t, "", "pack", "-data", dir, "-out", pack); err != nil {
		return false
	}
	b, err := os.ReadFile(pack)
	if err != nil {
		return false
	}
	puts, _, _, err := mesh.ReadPack(b)
	if err != nil {
		return false
	}
	for _, p := range puts {
		for _, o := range p.Records {
			if r, err := wwap.CheckRecord(o, ""); err == nil && wanted(r) {
				return true
			}
		}
	}
	return false
}

// Only run joins the mesh again. Another command on a folder that has left must not sign a new node record.
func TestCommandsAfterLeaving(t *testing.T) {
	a := makeNode(t, folder(t), "a", strings.Repeat("f", 32), "")
	// The control socket can answer before the node signs its first record.
	hasOwnRecord := func() bool {
		own, _ := mustStatus(t, a.dir)["own"].([]any)
		return len(own) == 1
	}
	a.start(t)
	defer a.stop(t)
	waitFor(t, 10*time.Second, hasOwnRecord)
	mustCommand(t, "leave", "-data", a.dir)
	select {
	case <-a.done:
		a.cmd = nil
	case <-time.After(5 * time.Second):
		t.Fatal("the leaving process did not stop")
	}
	for range 2 {
		if own, _ := mustStatus(t, a.dir)["own"].([]any); len(own) != 0 {
			t.Fatalf("status has signed %v", own)
		}
	}
	id := mustStatus(t, a.dir)["id"].(string)
	if !packHasWithdrawal(t, a.dir, id) {
		t.Fatal("the withdrawal is gone")
	}
	a.start(t)
	waitFor(t, 10*time.Second, hasOwnRecord)
}

// A node without an address asks nobody to find it: its node record has listed false (MSH-008), and status names no
// failed check for it.
func TestWithoutAnAddress(t *testing.T) {
	root := folder(t)
	a := makeNode(t, root, "a", strings.Repeat("9", 32), "")
	a.start(t)
	defer a.stop(t)
	card := filepath.Join(root, "a.card")
	mustCommand(t, "card", "-data", a.dir, "-out", card)
	c := &realProcess{dir: filepath.Join(root, "c"), listen: freeListen(t)}
	mustCommand(t, "init", "-data", c.dir, "-listen", c.listen, "-join", card, "-yes")
	c.start(t)
	defer c.stop(t)
	waitFor(t, 20*time.Second, func() bool { return contacts(mustStatus(t, c.dir)) == 1 })
	s := mustStatus(t, c.dir)
	for _, reason := range s["reasons"].([]any) {
		if reason == "NOT_FINDABLE" {
			t.Fatalf("reasons %v", s["reasons"])
		}
	}
	public := func(dir string) bool {
		return packHasRecord(t, dir, func(r *wwap.Record) bool { return r.Type == "wwap.node" && r.Str("issuer") == s["id"] })
	}
	if public(c.dir) {
		t.Fatal("the node puts its own unlisted record into a pack")
	}
	if public(a.dir) {
		t.Fatal("the contact passes the unlisted record on")
	}
}

func TestPutTellsWhatWasRefused(t *testing.T) {
	a := makeNode(t, folder(t), "a", strings.Repeat("8", 32), "")
	r, _ := signedListing(t, mustStatus(t, a.dir)["id"].(string))
	r.Obj["title"] = "changed after signing"
	b, err := json.Marshal(r.Obj)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(a.dir, "bad.json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := command(t, "", "put", "-data", a.dir, name); err == nil || !strings.Contains(out, "1 of 1 records were refused") {
		t.Fatalf("%v: %s", err, out)
	}
}

// status names the relays of this node, and what it does as a relay.
func TestStatusNamesRelays(t *testing.T) {
	const none, client = "relay", "No address is published"
	for _, c := range []struct {
		name string
		more string
		has  []string
		not  []string
	}{
		{"both settings off", `{}`, []string{client}, []string{none}},
		{"no place at a relay yet", `{"reservations": []}`, []string{client}, []string{none}},
		{"behind a relay", `{"reservations": [{"address": "https://192.0.2.1:8443", "until": "2030-01-01T00:00:00Z"}]}`,
			[]string{"through the relay https://192.0.2.1:8443, for now until 2030-01-01T00:00:00Z"}, []string{client}},
		{"a relay", `{"publishes_address": true, "addresses": ["https://192.0.2.1:8443"], "relay": {"reservations": 5, "circuits": 2}}`,
			[]string{"This node is a relay: circuits 2, reservations 5"}, []string{client}},
	} {
		var s map[string]any
		if err := json.Unmarshal([]byte(c.more), &s); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		printStatus(&out, s)
		for _, x := range c.has {
			if !strings.Contains(out.String(), x) {
				t.Errorf("%s: %q is missing in\n%s", c.name, x, out.String())
			}
		}
		for _, x := range c.not {
			if strings.Contains(out.String(), x) {
				t.Errorf("%s: %q is in\n%s", c.name, x, out.String())
			}
		}
	}
}
