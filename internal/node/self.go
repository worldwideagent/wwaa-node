package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	crand "crypto/rand"
	"crypto/sha3"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

type obj = map[string]any

// signer is one private key with its public description.
type signer struct {
	secret       []byte // for instants that nobody else should foresee
	suite, keyID string
	public       []byte
	sign         func([]byte) ([]byte, error)
}

func derive(seed []byte, label string, n int) []byte {
	return sha3.SumSHAKE256(append([]byte("wwaa-node key\x00"+label+"\x00"), seed...), n)
}

func newSigner(suite string, seed []byte, label string) (*signer, error) {
	s := &signer{suite: suite, secret: derive(seed, label+" drawing", 32)}
	if suite == "ml-dsa-65" {
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), derive(seed, label, mldsa.PrivateKeySize))
		if err != nil {
			return nil, err
		}
		s.public = k.PublicKey().Bytes()
		s.sign = func(p []byte) ([]byte, error) { return k.SignDeterministic(p, &mldsa.Options{}) }
	} else {
		n := map[string]int{"slh-dsa-shake-128s": 16, "slh-dsa-shake-128f": 16}[suite]
		if n == 0 {
			return nil, fmt.Errorf("suite %q is not offered", suite)
		}
		b := derive(seed, label, 3*n)
		k := wwap.NewSlhKey(suite, b[:n], b[n:2*n], b[2*n:])
		s.public = k.Public()
		s.sign = func(p []byte) ([]byte, error) { return k.Sign(p), nil }
	}
	s.keyID = wwap.KeyID(suite, s.public)
	return s, nil
}

func (s *signer) key() obj {
	return obj{"key_id": s.keyID, "suite": s.suite, "public_key": base64.RawURLEncoding.EncodeToString(s.public)}
}

// signed adds one signature to a record and checks its form (WIR-011, WIR-014).
func (s *signer) signed(o obj) (*wwap.Record, error) {
	delete(o, "signatures")
	p, err := wwap.SignedBytes(fmt.Sprintf("%v/%v", o["type"], o["version"]), o)
	if err != nil {
		return nil, err
	}
	v, err := s.sign(p)
	if err != nil {
		return nil, err
	}
	o["signatures"] = []any{obj{"suite": s.suite, "key_id": s.keyID, "value": base64.RawURLEncoding.EncodeToString(v)}}
	return wwap.CheckRecord(o, o["type"].(string))
}

// Self is the identity of this node with its working key and its TLS key.
type Self struct {
	ID       string
	Evidence obj
	Cert     tls.Certificate
	Pin      string
	work     *signer
	dir      string
	real     bool
	mu       sync.Mutex // guards work, Evidence, and revision
	revision int64
	old      bool     // the folder is from an earlier start
	signed   []string // types of the records that were signed when it was opened
}

// EvidenceSnapshot returns a copy of the current evidence safe for concurrent readers.
func (s *Self) EvidenceSnapshot() obj {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := emptyEvidence()
	for k := range out {
		if list, ok := s.Evidence[k].([]any); ok {
			out[k] = slices.Clone(list)
		}
	}
	return out
}

func (s *Self) delegationExpiry() (time.Time, bool) {
	ev := s.EvidenceSnapshot()
	list, _ := ev["delegations"].([]any)
	if len(list) == 0 {
		return time.Time{}, false
	}
	end, _ := list[0].(obj)["expires_at"].(string)
	at, err := time.Parse(time.RFC3339, end)
	return at, err == nil
}

func (s *Self) delegationEnded(now time.Time) bool {
	at, ok := s.delegationExpiry()
	return ok && !now.Before(at)
}

type selfFile struct {
	Identity   json.RawMessage `json:"identity"`
	Delegation json.RawMessage `json:"delegation"`
	TLSKey     []byte          `json:"tls_key,omitempty"`
	Revision   int64           `json:"revision"`
}

func emptyEvidence() obj {
	return obj{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}
}

// OpenSelf reads the identity from dir or makes it from the seed. The same seed
// always gives the same identity, also when the folder was lost. Without may it signs
// nothing that it can do without (MSH-031).
func OpenSelf(dir string, seed []byte, suite string, now time.Time, may bool) (*Self, error) {
	if seed == nil {
		return openRealSelf(dir, suite)
	}
	root, err := newSigner(suite, seed, "identity")
	if err != nil {
		return nil, err
	}
	work, err := newSigner(suite, seed, "work")
	if err != nil {
		return nil, err
	}
	s := &Self{work: work, dir: dir}
	var f selfFile
	if b, err := os.ReadFile(filepath.Join(dir, "self.json")); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	var idr, del *wwap.Record
	if f.Identity != nil {
		idr, _ = wwap.ParseRecord(f.Identity, "wwap.identity")
	}
	s.old = idr != nil
	if idr == nil {
		s.signed = append(s.signed, "wwap.identity")
		idr, err = root.signed(obj{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil,
			"keys": []any{root.key()}, "threshold": int64(1), "next": nil, "nonce": hex.EncodeToString(derive(seed, "nonce", 16)),
			"issued_at": wwap.FormatInstant(Epoch)})
		if err != nil {
			return nil, err
		}
	}
	s.ID = idr.Digest()
	if f.Delegation != nil {
		del, _ = wwap.ParseRecord(f.Delegation, "wwap.delegation")
	}
	if del == nil || may && (!now.Before(del.Time("expires_at").Add(-95*24*time.Hour)) || now.Before(del.Time("not_before"))) {
		s.signed = append(s.signed, "wwap.delegation")
		del, err = root.signed(obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": hex.EncodeToString(random(16)), "identity": s.ID,
			"identity_sequence": "0", "key": work.key(), "purposes": []any{"ask", "mesh", "offer"}, "limits": []any{},
			"not_before": wwap.FormatInstant(now.Add(-5 * time.Minute)), "expires_at": wwap.FormatInstant(now.Add(390 * 24 * time.Hour))})
		if err != nil {
			return nil, err
		}
	}
	s.Evidence = obj{"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": []any{}}
	s.revision = f.Revision
	if err := s.tls(f.TLSKey); err != nil {
		return nil, err
	}
	if s.old && len(s.signed) == 0 && len(f.TLSKey) > 0 {
		return s, nil
	}
	return s, s.save()
}

// InitSelf makes a real identity from three independent system secrets (WIR-018).
// The identity and next identity files are for offline storage, not for Run.
func InitSelf(dir, suite string, now time.Time) (*Self, error) {
	return initFolder(dir, suite, now, nil, nil)
}

// initUnfinished marks a folder into which init is moving files. An init that a power cut ended there has never said
// that the identity is ready, so the next one removes what is there. Without the mark a key file is never touched.
const initUnfinished = "init-unfinished"

var initFiles = []string{"identity.key", "identity-next.key", "working.key", "tls.key", "self.json", "config.json", "join.wwap"}

// clearUnfinished removes the parts of an init that did not end.
func clearUnfinished(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, initUnfinished)); err != nil {
		return nil
	}
	for _, name := range initFiles {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".init-*"))
	for _, name := range left {
		if err := os.RemoveAll(name); err != nil {
			return err
		}
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, initUnfinished))
}

// InitDir makes a real identity, config.json, and optional join.wwap in one step. An init that was interrupted while it
// moved files into a folder that existed before is cleared away by the next one.
func InitDir(dir, suite string, now time.Time, cfg FileConfig, join []byte) (*Self, error) {
	return initFolder(dir, suite, now, &cfg, join)
}

func initFolder(dir, suite string, now time.Time, cfg *FileConfig, join []byte) (*Self, error) {
	dir = filepath.Clean(dir)
	st, statErr := os.Stat(dir)
	exists := false
	switch {
	case statErr == nil:
		if !st.IsDir() {
			return nil, fmt.Errorf("the data path %s is not a folder", dir)
		}
		if err := clearUnfinished(dir); err != nil {
			return nil, fmt.Errorf("the parts of an init that was interrupted cannot be removed: %w", err)
		}
		for _, name := range []string{"self.json", "identity.key", "identity-next.key", "working.key", "tls.key"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return nil, fmt.Errorf("the data folder already has an identity; use another folder or run the existing node")
			} else if !os.IsNotExist(err) {
				return nil, fmt.Errorf("the data folder cannot be checked: %w", err)
			}
		}
		exists = true
	case !os.IsNotExist(statErr):
		return nil, fmt.Errorf("the data folder cannot be checked: %w", statErr)
	}
	secrets := make([][]byte, 3)
	for i := range secrets {
		secrets[i] = random(32)
	}
	root, err := newSigner(suite, secrets[0], "identity")
	if err != nil {
		return nil, err
	}
	next, err := newSigner(suite, secrets[1], "identity")
	if err != nil {
		return nil, err
	}
	work, err := newSigner(suite, secrets[2], "work")
	if err != nil {
		return nil, err
	}
	commitment, err := wwap.KeySetDigest([]any{next.key()}, 1)
	if err != nil {
		return nil, err
	}
	s := &Self{work: work, dir: dir, real: true}
	idr, err := root.signed(obj{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil,
		"keys": []any{root.key()}, "threshold": int64(1), "next": obj{"keys_digest": commitment, "threshold": int64(1)},
		"nonce": hexRandom(16), "issued_at": wwap.FormatInstant(now)})
	if err != nil {
		return nil, err
	}
	s.ID = idr.Digest()
	del, err := root.signed(obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": hexRandom(16), "identity": s.ID,
		"identity_sequence": "0", "key": work.key(), "purposes": nodePurposes(), "limits": []any{},
		"not_before": wwap.FormatInstant(now.Add(-5 * time.Minute)), "expires_at": wwap.FormatInstant(now.Add(390 * 24 * time.Hour))})
	if err != nil {
		return nil, err
	}
	s.Evidence = obj{"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": []any{}}
	if err := s.tls(nil); err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(s.Cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return nil, err
	}
	stageParent := filepath.Dir(dir)
	if exists {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("the data folder permissions cannot be set: %w", err)
		}
		stageParent = dir
	} else if err := os.MkdirAll(stageParent, 0o700); err != nil {
		return nil, fmt.Errorf("the data folder cannot be made: %w", err)
	}
	stage, err := os.MkdirTemp(stageParent, ".init-*")
	if err != nil {
		return nil, fmt.Errorf("the data folder cannot be made: %w", err)
	}
	committed := false
	var installed []string
	defer func() {
		if !committed {
			_ = os.RemoveAll(stage)
			for _, p := range slices.Backward(installed) { // the mark goes last
				_ = os.Remove(p)
			}
		}
	}()
	if err := os.Chmod(stage, 0o700); err != nil {
		return nil, fmt.Errorf("the data folder permissions cannot be set: %w", err)
	}
	files := []struct {
		name   string
		secret []byte
	}{
		{"identity.key", secrets[0]},
		{"identity-next.key", secrets[1]},
		{"working.key", secrets[2]},
		{"tls.key", der},
	}
	var names []string
	for _, f := range files {
		if err := writeSecret(filepath.Join(stage, f.name), f.secret); err != nil {
			return nil, err
		}
		names = append(names, f.name)
	}
	s.dir = stage
	if err := s.save(); err != nil {
		return nil, err
	}
	names = append(names, "self.json")
	if cfg != nil {
		if err := SaveConfig(stage, *cfg); err != nil {
			return nil, fmt.Errorf("config.json cannot be written; check the data folder: %w", err)
		}
		names = append(names, "config.json")
	}
	if len(join) > 0 {
		if err := SaveJoin(stage, join); err != nil {
			return nil, fmt.Errorf("the joining card cannot be stored; check the data folder: %w", err)
		}
		names = append(names, "join.wwap")
	}
	if err := syncDir(stage); err != nil {
		return nil, fmt.Errorf("the data folder cannot be synced: %w", err)
	}
	if !exists {
		if err := renameSynced(stage, dir); err != nil {
			return nil, fmt.Errorf("the data folder cannot be moved into place: %w", err)
		}
	} else {
		mark := filepath.Join(dir, initUnfinished)
		installed = append(installed, mark)
		if err := writeFile(mark, nil); err != nil {
			return nil, fmt.Errorf("the data folder cannot be written: %w", err)
		}
		for _, name := range names {
			dst := filepath.Join(dir, name)
			if err := os.Rename(filepath.Join(stage, name), dst); err != nil {
				return nil, fmt.Errorf("%s cannot be installed: %w", name, err)
			}
			installed = append(installed, dst)
		}
		if err := os.Remove(stage); err != nil {
			return nil, fmt.Errorf("the temporary init folder cannot be removed: %w", err)
		}
		if err := syncDir(dir); err != nil {
			return nil, fmt.Errorf("the data folder cannot be synced: %w", err)
		}
		if err := os.Remove(mark); err != nil {
			return nil, fmt.Errorf("the data folder cannot be written: %w", err)
		}
		if err := syncDir(dir); err != nil {
			return nil, fmt.Errorf("the data folder cannot be synced: %w", err)
		}
	}
	s.dir = dir
	committed = true
	return s, nil
}

func writeSecret(name string, secret []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%s cannot be written: %w", filepath.Base(name), err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err = f.Write([]byte(hex.EncodeToString(secret) + "\n")); err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		return fmt.Errorf("%s cannot be written: %w", filepath.Base(name), err)
	}
	ok = true
	return nil
}

func replaceSecret(name string, secret []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".key-*")
	if err != nil {
		return fmt.Errorf("the replacement key cannot be written: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err == nil {
		_, err = f.Write([]byte(hex.EncodeToString(secret) + "\n"))
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = renameSynced(tmp, name)
	}
	if err != nil {
		return fmt.Errorf("the replacement key cannot be installed: %w", err)
	}
	return nil
}

func readSecret(name string) ([]byte, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", filepath.Base(name), err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s is damaged; restore it from the operator's copy", filepath.Base(name))
	}
	return secret, nil
}

func openRealSelf(dir, suite string) (*Self, error) {
	if _, err := os.Stat(filepath.Join(dir, initUnfinished)); err == nil {
		return nil, fmt.Errorf("init was interrupted in this folder; run init again")
	}
	b, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err != nil {
		return nil, fmt.Errorf("the identity state cannot be read; run init first: %w", err)
	}
	var f selfFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("the identity state is damaged; restore the data folder: %w", err)
	}
	idr, err := wwap.ParseRecord(f.Identity, "wwap.identity")
	if err != nil {
		return nil, fmt.Errorf("the identity record is damaged; restore the data folder: %w", err)
	}
	del, err := wwap.ParseRecord(f.Delegation, "wwap.delegation")
	if err != nil {
		return nil, fmt.Errorf("the delegation is damaged; restore it with renew: %w", err)
	}
	secret, err := readSecret(filepath.Join(dir, "working.key"))
	if err != nil {
		return nil, err
	}
	work, err := newSigner(suite, secret, "work")
	if err != nil {
		return nil, err
	}
	if del.Obj["key"].(obj)["key_id"] != work.keyID { // renew was interrupted after it had stored the delegation
		if x, err := readSecret(filepath.Join(dir, nextWorkingKey)); err == nil {
			if next, err := newSigner(suite, x, "work"); err == nil && del.Obj["key"].(obj)["key_id"] == next.keyID {
				if err := renameSynced(filepath.Join(dir, nextWorkingKey), filepath.Join(dir, "working.key")); err != nil {
					return nil, fmt.Errorf("the new working key cannot take its place: %w", err)
				}
				work, secret = next, x
			}
		}
	}
	if del.Str("identity") != idr.Digest() || del.Obj["key"].(obj)["key_id"] != work.keyID {
		return nil, fmt.Errorf("the working key does not match the delegation; restore the matching files or renew the delegation")
	}
	s := &Self{ID: idr.Digest(), work: work, dir: dir, real: true, old: true, revision: f.Revision}
	s.Evidence = obj{"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": []any{}}
	der, err := readSecret(filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	return s, s.tls(der)
}

func (s *Self) signWork(o obj) (*wwap.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.work.signed(o)
}

// nextWorkingKey is the file of a new working key until its delegation is stored.
const nextWorkingKey = "working-next.key"

// nodePurposes is what the working key of a real node may sign: questions and what belongs to the mesh. It cannot spend,
// and it cannot offer anything in the name of the operator.
func nodePurposes() []any { return []any{"ask", "mesh"} }

// signs tells whether the present working key signed a record.
func (s *Self) signs(r *wwap.Record) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(r.Arr("signatures"), func(x any) bool { return x.(obj)["key_id"] == s.work.keyID })
}

// drawing is the secret from which instants are drawn that nobody else should foresee.
func (s *Self) drawing() []byte { s.mu.Lock(); defer s.mu.Unlock(); return s.work.secret }

func (s *Self) revisionNow() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.revision }

func hexRandom(n int) string { return hex.EncodeToString(random(n)) }

func random(n int) []byte { b := make([]byte, n); _, _ = crand.Read(b); return b }

// tls makes an ordinary certificate that names nothing of WWAP (MSH-058). What
// counts is the digest of its public key, the pin of MSH-009.
func (s *Self) tls(der []byte) error {
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		if k, err = ecdsa.GenerateKey(elliptic.P256(), crand.Reader); err != nil {
			return err
		}
	}
	t := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(random(15)), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(3650 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	c, err := x509.CreateCertificate(crand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return err
	}
	s.Cert = tls.Certificate{Certificate: [][]byte{c}, PrivateKey: k}
	s.Pin, err = pinOf(&k.PublicKey)
	return err
}

func pinOf(pub any) (string, error) {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return wwap.RawDigest(b), nil
}

func (s *Self) save() error {
	id, _ := wwap.Canonical(s.Evidence["identity_records"].([]any)[0])
	del, _ := wwap.Canonical(s.Evidence["delegations"].([]any)[0])
	k, err := x509.MarshalECPrivateKey(s.Cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return err
	}
	f := selfFile{Identity: id, Delegation: del, Revision: s.revision}
	if !s.real {
		f.TLSKey = k
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileMode(filepath.Join(s.dir, "self.json"), b, s.real)
}

// syncDir flushes the directory entries so a rename survives a loss of power.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}

// renameSynced moves oldPath to newPath and syncs the containing folder.
func renameSynced(oldPath, newPath string) error {
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	return syncDir(filepath.Dir(newPath))
}

// writeFile replaces a durable file in one step and syncs its folder, so that a power cut leaves the old or the new one.
func writeFile(name string, b []byte) error {
	return writeFileMode(name, b, true)
}

func writeFileMode(name string, b []byte, durable bool) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil && durable {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if durable {
		return renameSynced(f.Name(), name)
	}
	return os.Rename(f.Name(), name)
}

// Slot signs the next revision of a record with a slot. The revision is the number
// of seconds up to issued_at (MSH-006), and the period 90 days (MSH-007). It is
// stored before the record is used, so a restart never uses a number twice.
func (s *Self) Slot(o obj, now time.Time) (*wwap.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := now.Unix()
	if sec <= s.revision {
		sec = s.revision + 1
	}
	at := time.Unix(sec, 0).UTC()
	s.revision = sec
	if err := s.save(); err != nil {
		return nil, err
	}
	o["version"], o["issuer"], o["revision"] = int64(1), s.ID, strconv.FormatInt(sec, 10)
	o["issued_at"], o["expires_at"] = wwap.FormatInstant(at), wwap.FormatInstant(at.Add(90*24*time.Hour))
	return s.work.signed(o)
}
