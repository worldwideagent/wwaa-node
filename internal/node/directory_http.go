package node

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/dirset"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const extReconcile = "reconcile/1"

func isReconcileFind(b []byte) bool { return bytes.Contains(b, []byte(`"`+extReconcile+`"`)) }

func parseUintField(m obj, k string) (uint64, error) {
	s, ok := m[k].(string)
	if !ok {
		return 0, dirset.ErrMalformed
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, dirset.ErrMalformed
	}
	return v, nil
}

func parseDigestField(m obj, k string) (dirset.Digest, error) {
	s, ok := m[k].(string)
	if !ok {
		return dirset.Digest{}, dirset.ErrMalformed
	}
	return dirset.ParseDigest(s)
}

func parseItemNames(items []any) ([]dirset.Digest, error) {
	names := make([]dirset.Digest, 0, len(items))
	for _, x := range items {
		m, ok := x.(obj)
		if !ok {
			return nil, dirset.ErrMalformed
		}
		nm, err := parseDigestField(m, "name")
		if err != nil {
			return nil, err
		}
		names = append(names, nm)
	}
	return names, nil
}

// answerReconcileFind handles POST /wwap/v1/mesh/find with critical extension reconcile/1.
func (s *server) answerReconcileFind(r *http.Request, b []byte, address, group string) (obj, error) {
	n := s.n
	v, err := wwap.ParseStrictDepth(b, wwap.MaxDepth+wwap.MessageLevels)
	if err != nil {
		return nil, err
	}
	body, ok := v.(obj)
	if !ok {
		return nil, wwap.Refuse(wwap.Malformed, "find body is not an object")
	}
	recRaw, ok1 := body["record"].(obj)
	evRaw, ok2 := body["evidence"].(obj)
	if !ok1 || !ok2 {
		return nil, wwap.Refuse(wwap.Malformed, "record or evidence is missing")
	}
	extMap, _ := recRaw["extensions"].(obj)
	critArr, _ := recRaw["critical_extensions"].([]any)
	reconcileRaw, hasExt := extMap[extReconcile].(obj)
	if !hasExt || !slices.Contains(critArr, any(extReconcile)) {
		return nil, wwap.Refuse(wwap.Malformed, "reconcile/1 must be in both extensions and critical_extensions")
	}
	for _, c := range critArr {
		if c != extReconcile {
			return nil, wwap.Refuse(wwap.UnsupportedCritical, "reconcile/1 cannot be combined with other critical extensions")
		}
	}

	baseRec, baseExt := maps.Clone(recRaw), maps.Clone(extMap)
	delete(baseExt, extReconcile)
	if len(baseExt) == 0 {
		delete(baseRec, "extensions")
	} else {
		baseRec["extensions"] = baseExt
	}
	delete(baseRec, "critical_extensions")
	q, err := wwap.CheckRecord(baseRec, "wwap.find")
	if err != nil {
		return nil, err
	}
	if q.Str("mesh") != n.cfg.Mesh {
		return nil, wwap.Refuse(wwap.NotWanted, "another mesh")
	}
	n.heardFrom(address)

	if asker := q.Str("issuer"); asker != "" {
		if q.Str("audience") != n.self.ID {
			return nil, wwap.Refuse(wwap.BindingMismatch, "the question is for somebody else")
		}
		now := n.clock.Now()
		if d := now.Sub(q.Time("issued_at")); d > wwap.Skew || d < -wwap.Skew {
			return nil, &wwap.Error{Code: wwap.NotCurrent, Msg: "question outside clock skew", ProviderTime: now}
		}
		origMsg, err := wwap.SignedBytes("wwap.find/1", recRaw)
		if err != nil {
			return nil, err
		}
		sigBytes, err := wwap.Canonical(recRaw["signatures"])
		if err != nil {
			return nil, err
		}
		if n.dirVerifyWithEvidence(asker, origMsg, sigBytes, evRaw) != nil {
			return nil, wwap.Refuse(wwap.SignatureInvalid, "find signature invalid")
		}
	}
	sign, _ := q.Obj["sign"].(bool)
	if sign {
		if err := s.take("sign", address, group, signedEach); err != nil {
			return nil, err
		}
	}

	regStr := q.Str("region")
	if regStr == "" {
		regStr = dirset.WholeSpace.String()
	}
	reg, err := dirset.ParseRegion(regStr)
	if err != nil {
		return nil, wwap.Refuse(wwap.Malformed, "invalid region")
	}
	var snapStr string
	if raw := reconcileRaw["snapshot"]; raw != nil {
		if s, ok := raw.(string); ok {
			snapStr = s
		} else {
			return nil, wwap.Refuse(wwap.Malformed, "invalid reconcile snapshot")
		}
	}
	cursor := 0
	if raw := reconcileRaw["cursor"]; raw != nil {
		switch cv := raw.(type) {
		case string:
			c, err := strconv.Atoi(cv)
			if err != nil || c < 0 {
				return nil, wwap.Refuse(wwap.Malformed, "invalid reconcile cursor")
			}
			cursor = c
		case int64:
			if cv < 0 {
				return nil, wwap.Refuse(wwap.Malformed, "invalid reconcile cursor")
			}
			cursor = int(cv)
		default:
			return nil, wwap.Refuse(wwap.Malformed, "invalid reconcile cursor")
		}
	}
	var wantChildren bool
	if raw := reconcileRaw["children"]; raw != nil {
		if b, ok := raw.(bool); ok {
			wantChildren = b
		} else {
			return nil, wwap.Refuse(wwap.Malformed, "invalid reconcile children flag")
		}
	}
	var fetchNames []string
	if raw := reconcileRaw["names"]; raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return nil, wwap.Refuse(wwap.Malformed, "invalid requested names")
		}
		if len(arr) > dirset.MaxNamesPerTurn {
			return nil, wwap.Refuse(wwap.TooLarge, "too many requested names")
		}
		for _, x := range arr {
			ns, ok := x.(string)
			if !ok || wwap.CheckDigestText(ns) != nil {
				return nil, wwap.Refuse(wwap.Malformed, "invalid requested name")
			}
			fetchNames = append(fetchNames, ns)
		}
	}

	var now time.Time
	var syncErr error
	n.dirLock(func() {
		now = n.clock.Now()
		syncErr = n.dirSyncLocked(now)
	})
	if syncErr != nil {
		return nil, wwap.Refuse(wwap.Busy, "directory mirror incomplete")
	}
	queryDigest, err := wwap.RecordDigest(recRaw)
	if err != nil {
		return nil, err
	}
	fpCanon, err := wwap.Canonical([]any{q.Obj["mesh"], q.Obj["region"], q.Obj["types"], extMap["filter/1"]})
	if err != nil {
		return nil, err
	}
	_, fpHex, _ := strings.Cut(wwap.RawDigest(fpCanon), ":")
	questionMark := fpHex[:16]

	itemsList, withList, evOut := []any{}, []any{}, emptyEvidence()
	encloseOneLocked := func(raw []byte, recObj *wwap.Record, room *int64) bool {
		mergedEv := mergeEvidenceMaps(evOut, n.hold.EvidenceFor(recObj.Str("issuer")))
		evBytes, _ := wwap.Canonical(mergedEv)
		curEvBytes, _ := wwap.Canonical(evOut)
		delta := int64(len(raw)) + int64(len(evBytes)-len(curEvBytes))
		if delta > *room {
			return false
		}
		*room -= delta
		withList, evOut = append(withList, recObj.Obj), mergedEv
		return true
	}
	var (
		more       bool
		recExt     obj
		snapDigest string
		nextCursor string
	)
	if len(fetchNames) > 0 {
		room, enclosing := max(q.Int("bytes"), 0), true
		n.dirLock(func() {
			for _, nm := range fetchNames {
				raw, ok := n.hold.Get(nm)
				if !ok {
					continue
				}
				recObj, err := wwap.ParseRecord(raw, dirset.ListingRecordType)
				if err != nil {
					continue
				}
				itemsList = append(itemsList, obj{"name": recObj.Digest(), "type": recObj.Type, "size": strconv.Itoa(len(raw))})
				if !enclosing || !encloseOneLocked(raw, recObj, &room) {
					enclosing, more = false, true
				}
			}
		})
		snapSum, err := n.dir.set.OpenSnapshot()
		if err != nil {
			return nil, wwap.Refuse(wwap.Busy, "%v", err)
		}
		snapDigest, nextCursor = snapSum.Snapshot.String(), strconv.Itoa(len(withList))
		recExt = obj{
			"snapshot": snapDigest, "region": reg.String(), "count": strconv.FormatUint(snapSum.Count, 10),
			"root": snapSum.Root.String(), "cursor": nextCursor, "expires_at": wwap.FormatInstant(snapSum.ExpiresAt),
		}
	} else {
		resp, err := n.dir.set.Find(dirset.FindRequest{
			Mesh: n.cfg.Mesh, Region: reg.String(), Types: []string{dirset.ListingRecordType},
			Snapshot: snapStr, Cursor: cursor, Limit: int(q.Int("limit")),
			Bytes: int(min(q.Int("bytes"), dirset.MaxBytesPerTurn)), Children: wantChildren,
		})
		if err != nil {
			if errors.Is(err, dirset.ErrSnapshotExpired) {
				return nil, wwap.Refuse(wwap.NotCurrent, "reconciliation snapshot expired")
			}
			return nil, wwap.Refuse(wwap.Malformed, "%v", err)
		}
		more = resp.More
		itemsList = make([]any, 0, len(resp.Items))
		room, enclosing := max(q.Int("bytes"), 0), q.Int("bytes") > 0
		n.dirLock(func() {
			for _, nm := range resp.Items {
				var raw []byte
				var held bool
				sz, ok := n.dir.set.RecordSize(nm)
				if !ok || enclosing {
					raw, held = n.hold.Get(nm.String())
					if held {
						sz = len(raw)
					}
				}
				itemsList = append(itemsList, obj{"name": nm.String(), "type": dirset.ListingRecordType, "size": strconv.Itoa(sz)})
				if !enclosing {
					continue
				}
				if !held {
					enclosing = false
					continue
				}
				recObj, err := wwap.ParseRecord(raw, dirset.ListingRecordType)
				if err != nil || !encloseOneLocked(raw, recObj, &room) {
					enclosing = false
				}
			}
		})
		snapDigest, nextCursor = resp.Reconcile.Snapshot, strconv.FormatUint(uint64(resp.Reconcile.Cursor), 10)
		recExt = obj{
			"snapshot": snapDigest, "region": resp.Reconcile.Region, "count": strconv.FormatUint(resp.Reconcile.Count, 10),
			"root": resp.Reconcile.Root, "cursor": nextCursor, "expires_at": wwap.FormatInstant(resp.Reconcile.ExpiresAt),
		}
		if len(resp.Reconcile.Children) == 16 {
			ch := make([]any, 16)
			for i, c := range resp.Reconcile.Children {
				ch[i] = obj{"region": c.Region.String(), "count": strconv.FormatUint(c.Count, 10), "root": c.Root.String()}
			}
			recExt["children"] = ch
		}
	}

	var ownReg any
	var near []mesh.Peer
	n.dirLock(func() {
		if !n.choosing { // MSH-019: match own node record (null while choosing region)
			if own := n.table.Own(); own != nil {
				ownReg = own.String()
			}
		}
		near = n.table.Near(&reg, now)
	})
	nearList := make([]any, 0, min(len(near), 16))
	for _, p := range near {
		if len(nearList) == 16 || len(p.At) == 0 {
			continue
		}
		at := make([]any, 0, min(len(p.At), 4))
		for i := 0; i < len(p.At) && i < 4; i++ {
			at = append(at, obj{"binding": p.At[i].Binding, "address": p.At[i].Address})
		}
		var pr any
		if p.Region != nil {
			pr = p.Region.String()
		}
		nearList = append(nearList, obj{"id": p.ID, "at": at, "region": pr})
	}
	orderName := "dir"
	if _, snapHex, ok := strings.Cut(snapDigest, ":"); ok && len(snapHex) >= 12 {
		orderName = "dir-" + snapHex[:12]
	}
	if nextCursor == "" {
		nextCursor = "0"
	}
	foundObj := obj{
		"type": "wwap.found", "version": int64(1), "issuer": n.self.ID, "query": queryDigest,
		"as_of": wwap.FormatInstant(now), "region": ownReg, "covers": true, "items": itemsList,
		"next": orderName + "." + nextCursor + "." + questionMark, "more": more, "near": nearList,
		"extensions": obj{extReconcile: recExt}, "critical_extensions": []any{extReconcile},
	}
	if sign {
		var mayErr error
		n.dirLock(func() { mayErr = n.maySign() })
		if mayErr != nil {
			return nil, wwap.Refuse(wwap.Busy, "%v", mayErr)
		}
		pBytes, err := wwap.SignedBytes("wwap.found/1", foundObj)
		if err != nil {
			return nil, err
		}
		sigJSON, err := n.dirSignBytes(pBytes)
		if err != nil {
			return nil, wwap.Refuse(wwap.Busy, "%v", err)
		}
		sv, err := wwap.ParseStrict(sigJSON)
		if err != nil {
			return nil, err
		}
		foundObj["signatures"] = sv
		evOut = n.withOwn(evOut)
		n.count.Signed.Add(1)
	}
	return obj{"record": foundObj, "with": withList, "evidence": evOut}, nil
}

// answerDirectoryPutReceipt syncs records.jsonl and persists dirset.json BEFORE returning wwap.held.
func (s *server) answerDirectoryPutReceipt(p mesh.Put, results []mesh.Result, now time.Time) (any, obj, error) {
	n := s.n
	var names []string
	var minExpiry time.Time
	var accepted []dirset.Record
	for i, res := range results {
		if res.Status != "kept" && res.Status != "known" {
			continue
		}
		names = append(names, res.Name)
		if i < len(p.Records) {
			if raw, err := wwap.Canonical(p.Records[i]); err == nil {
				if rec, err := wwap.ParseRecord(raw, dirset.ListingRecordType); err == nil {
					if exp := rec.Time("expires_at"); !exp.IsZero() && (minExpiry.IsZero() || exp.Before(minExpiry)) {
						minExpiry = exp
					}
					if dr, err := wwapToDirRecord(rec, raw); err == nil {
						accepted = append(accepted, dr)
					}
				}
			}
		}
	}
	if len(names) == 0 {
		return nil, emptyEvidence(), nil
	}
	var preErr error
	n.dirLock(func() {
		if err := n.maySign(); err != nil {
			preErr = wwap.Refuse(wwap.Busy, "%v", err)
		} else if n.dirSyncLocked(now) != nil {
			preErr = wwap.Refuse(wwap.Busy, "directory mirror incomplete")
		} else {
			for _, nm := range names {
				if !n.hold.Has(nm) {
					preErr = wwap.Refuse(wwap.Busy, "promised record no longer held")
					break
				}
				if right := n.hold.RightOf(nm); !right.IsZero() && (minExpiry.IsZero() || right.Before(minExpiry)) {
					minExpiry = right
				}
			}
		}
	})
	if preErr != nil {
		return nil, emptyEvidence(), preErr
	}
	if n.syncRecordsFile() != nil {
		return nil, emptyEvidence(), wwap.Refuse(wwap.Busy, "store sync failed")
	}
	root, nowSec := mesh.Root(names), now.UTC().Truncate(time.Second)
	until := nowSec.Add(dirset.MaxListingPeriod)
	if !minExpiry.IsZero() && minExpiry.Before(until) && minExpiry.After(nowSec) {
		until = minExpiry.UTC().Truncate(time.Second)
	}
	rec, err := n.self.signWork(obj{
		"type": "wwap.held", "version": int64(1), "issuer": n.self.ID, "revision": strconv.FormatInt(nowSec.Unix(), 10),
		"of": obj{"kind": "set", "name": nil}, "root": root, "count": strconv.Itoa(len(names)),
		"size": nil, "from": "0", "to": strconv.Itoa(len(names)), "state": "held", "withdrawn": false,
		"issued_at": wwap.FormatInstant(nowSec), "expires_at": wwap.FormatInstant(until),
	})
	if err != nil {
		return nil, emptyEvidence(), wwap.Refuse(wwap.Busy, "%v", err)
	}
	hr, err := parseWWAPHeld(rec.Obj)
	if err != nil {
		return nil, emptyEvidence(), wwap.Refuse(wwap.Busy, "invalid held receipt")
	}
	promises := make([]dirset.PromiseRecord, 0, len(accepted))
	for _, dr := range accepted {
		promises = append(promises, dirset.PromiseRecord{
			Slot: dr.Slot, RecordName: dr.Name.String(), HeldRoot: root,
			HeldDigest: rec.Digest(), IssuedAt: nowSec, ExpiresAt: until,
		})
	}
	if n.dir.set.RecordPromises(promises, &hr) != nil {
		return nil, emptyEvidence(), wwap.Refuse(wwap.Busy, "promise persistence failed")
	}
	n.signedRecord(rec, true)
	return rec.Obj, n.withOwn(emptyEvidence()), nil
}

func (s *server) directoryHead(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	address, group := remote(r)
	if err := s.take("find", address, group, s.n.cfg.Rate); err != nil {
		refuse(w, err)
		return
	}
	var topic *string
	if t := r.URL.Query().Get("topic"); t != "" {
		if dirset.ValidateTopic(t) != nil {
			refuse(w, wwap.Refuse(wwap.Malformed, "invalid topic"))
			return
		}
		topic = &t
	}
	head, ev, err := s.n.DirectoryHead(topic)
	if err != nil {
		code := wwap.Busy
		if errors.Is(err, dirset.ErrMalformed) {
			code = wwap.Malformed
		}
		refuse(w, wwap.Refuse(code, "%v", err))
		return
	}
	headObj, err := dirHeadToObj(head)
	if err != nil {
		refuse(w, err)
		return
	}
	answerWith(w, obj{"head": headObj, "evidence": ev})
}

func (s *server) directoryProof(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	b, err := s.read(w, r, 16384)
	if err != nil {
		refuse(w, err)
		return
	}
	address, group := remote(r)
	if err := s.take("find", address, group, s.n.cfg.Rate); err != nil {
		refuse(w, err)
		return
	}
	v, err := wwap.ParseStrict(b)
	if err != nil {
		refuse(w, err)
		return
	}
	req, ok := v.(obj)
	if !ok {
		refuse(w, wwap.Refuse(wwap.Malformed, "proof request must be an object"))
		return
	}
	issuer, _ := req["issuer"].(string)
	listingID, _ := req["listing_id"].(string)
	var topic *string
	if ts, ok := req["topic"].(string); ok && ts != "" {
		if dirset.ValidateTopic(ts) != nil {
			refuse(w, wwap.Refuse(wwap.Malformed, "invalid topic"))
			return
		}
		topic = &ts
	}
	head, ok := s.n.dir.set.LatestHead(topic)
	if !ok {
		if head, _, err = s.n.DirectoryHead(topic); err != nil {
			refuse(w, wwap.Refuse(wwap.NotHeld, "no signed head available"))
			return
		}
	}
	proof, included, err := s.n.DirectoryProve(head, issuer, listingID)
	if err != nil {
		refuse(w, wwap.Refuse(wwap.Malformed, "%v", err))
		return
	}
	headObj, err := dirHeadToObj(head)
	if err != nil {
		refuse(w, err)
		return
	}
	answerWith(w, obj{
		"head": headObj, "included": included,
		"proof": base64.RawURLEncoding.EncodeToString(proof), "evidence": s.n.self.EvidenceSnapshot(),
	})
}

func (n *Node) dirExportHeads() ([]any, obj) {
	heads := n.dir.heads.ForExchange(dirHeadExchangeN)
	arr := make([]any, 0, len(heads))
	outEv := emptyEvidence()
	for _, h := range heads {
		ho, err := dirHeadToObj(h)
		if err != nil {
			continue
		}
		arr = append(arr, ho)
		if h.Issuer == n.self.ID {
			outEv = mergeEvidenceMaps(outEv, n.self.EvidenceSnapshot())
		} else {
			var ev obj
			n.dirLock(func() { ev = n.hold.EvidenceFor(h.Issuer) })
			outEv = mergeEvidenceMaps(outEv, ev)
		}
	}
	return arr, outEv
}

func (n *Node) dirImportHeads(inHeads []any, evRaw obj, logEq bool) ([]dirset.AuditResult, int) {
	var results []dirset.AuditResult
	equivocations := 0
	verify := func(issuer string, msg, sig []byte) error {
		return n.dirVerifyWithEvidence(issuer, msg, sig, evRaw)
	}
	for _, x := range inHeads {
		m, ok := x.(obj)
		if !ok {
			continue
		}
		var head dirset.DirectoryHead
		head.Type, _ = m["type"].(string)
		if v, ok := m["version"].(int64); ok {
			head.Version = int(v)
		}
		head.Issuer, _ = m["issuer"].(string)
		if rawTopic := m["topic"]; rawTopic != nil {
			ts, ok := rawTopic.(string)
			if !ok {
				continue
			}
			head.Topic = &ts
		}
		rev, e1 := parseUintField(m, "revision")
		cnt, e2 := parseUintField(m, "count")
		root, e3 := parseDigestField(m, "root")
		issStr, _ := m["issued_at"].(string)
		expStr, _ := m["expires_at"].(string)
		iss, e4 := wwap.ParseInstant(issStr)
		exp, e5 := wwap.ParseInstant(expStr)
		if cmp.Or(e1, e2, e3, e4, e5) != nil {
			continue
		}
		head.Revision, head.Count, head.Root, head.IssuedAt, head.ExpiresAt = rev, cnt, root, iss, exp
		if sigs, ok := m["signatures"].([]any); ok && len(sigs) > 0 {
			sb, err := wwap.Canonical(sigs)
			if err != nil {
				continue
			}
			head.Signature = sb
		}
		if head.Validate() != nil {
			continue
		}
		if head.Issuer == n.self.ID && errors.Is(n.dir.set.ObserveOwnHead(head), dirset.ErrSecondWriter) {
			n.dirLock(func() {
				n.second.Seen(head.Revision, uint64(n.self.revisionNow()), n.covers, n.clock.Now())
				n.dirUpdateHeadBlockLocked(n.clock.Now())
			})
			n.tell(ownNewer)
		}
		if res, err := n.dir.heads.Add(head, verify); err == nil {
			results = append(results, res)
			if res.Outcome == dirset.OutcomeEquivocation {
				equivocations++
				if logEq {
					n.log("directory_equivocation", obj{"directory": head.Issuer, "revision": head.Revision})
				}
			}
		}
	}
	return results, equivocations
}

func (s *server) directoryHeads(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	b, err := s.read(w, r, wwap.MaxPutBytes)
	if err != nil {
		refuse(w, err)
		return
	}
	address, group := remote(r)
	if err := s.take("find", address, group, s.n.cfg.Rate); err != nil {
		refuse(w, err)
		return
	}
	v, err := wwap.ParseStrictDepth(b, wwap.MaxDepth+wwap.MessageLevels)
	if err != nil {
		refuse(w, err)
		return
	}
	req, ok := v.(obj)
	if !ok {
		refuse(w, wwap.Refuse(wwap.Malformed, "heads body must be an object"))
		return
	}
	evRaw, _ := req["evidence"].(obj)
	inHeads, _ := req["heads"].([]any)
	if len(inHeads) > dirHeadExchangeN {
		refuse(w, wwap.Refuse(wwap.TooLarge, "too many heads"))
		return
	}
	results, equivocations := s.n.dirImportHeads(inHeads, evRaw, true)
	outArr, outEv := s.n.dirExportHeads()
	answerWith(w, obj{"accepted": int64(len(results)), "equivocations": int64(equivocations), "heads": outArr, "evidence": outEv})
}

// dirCallPeer sends one JSON POST through n.mayTry + n.client.withAttempt + n.client.call,
// holding a dialSlot until both HTTP exchange and verifyReply finish.
func (n *Node) dirCallPeer(ctx context.Context, p mesh.Peer, path string, body obj, requireSigned bool, verifyReply func(obj) error) (obj, *reply, error) {
	if len(p.At) == 0 {
		return nil, nil, errNoAddress
	}
	err := errNoAddress
	n.waitForNames(ctx, p.At)
	for _, a := range p.At {
		free := false
		if n.table.Now {
			n.dirLock(func() {
				if c := n.table.Get(p.ID); c != nil && c.Used == a {
					free = true
				}
			})
		}
		reqCtx, att, ok := n.mayTry(ctx, a, p.ID, free)
		if !ok {
			continue
		}
		reqCtx, release := n.client.withAttempt(reqCtx)
		pins := n.pinsOf(p.ID, a.Address)
		said := purposeOf(reqCtx)
		if said.room == 0 {
			if requireSigned && len(pins) == 0 {
				said.room = dirUnknownReserve
			} else {
				said.room = dirPinnedReserve
			}
		}
		res, rep, callErr := n.client.call(withPurpose(reqCtx, said), a.Address, path, pins, body, 0)
		if callErr == nil && verifyReply != nil {
			callErr = verifyReply(res)
		}
		release()
		if callErr == nil {
			if len(pins) > 0 || requireSigned {
				n.answered(att, p.ID)
			} else {
				n.tried(att)
			}
			return res, rep, nil
		}
		if busy, ok := isBusy(callErr); n.table.Now && ok {
			n.busyAttempt(att, retrySeconds(busy))
		} else {
			n.tried(att)
		}
		err = callErr
		if errors.Is(err, errLimit) || isRefusal(err) || ctx.Err() != nil {
			return nil, rep, err
		}
	}
	return nil, nil, err
}

func (n *Node) execReconcileStep(ctx context.Context, rp rankedDirPeer, sess *dirPeerSession, step dirset.ReconcileStep, reserve int64) error {
	if step.Kind == dirset.StepOfferMissing {
		return n.execOfferStep(ctx, rp, sess, step)
	}
	sign := !rp.pinned
	load := purposeOf(ctx).load
	maxBytes := int(min(max(load.left()-reserve, 0), dirset.MaxBytesPerTurn))
	if step.Kind == dirset.StepFetchMissing && maxBytes == 0 && load.bytes.Load() == 0 {
		maxBytes = dirset.MaxBytesPerTurn
	}
	recExt := obj{"region": step.Region.String(), "cursor": strconv.FormatUint(uint64(step.Cursor), 10)}
	if step.Kind != dirset.StepOpenSnapshot {
		recExt["snapshot"] = step.RemoteSnapshot.String()
	}
	if step.Kind == dirset.StepProbeChildren {
		recExt["children"] = true
	}
	if step.Kind == dirset.StepFetchMissing {
		names := make([]any, len(step.FetchNames))
		for i, nm := range step.FetchNames {
			names[i] = nm.String()
		}
		recExt["names"] = names
	}
	reqBytes := 0
	if step.Kind == dirset.StepFetchMissing {
		reqBytes = maxBytes
	}
	findRec := obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": n.cfg.Mesh, "region": step.Region.String(), "types": []any{dirset.ListingRecordType},
		"after": nil, "limit": int64(min(max(step.Limit, 1), dirset.MaxNamesPerTurn)),
		"bytes": int64(reqBytes), "wait": int64(0), "sign": sign, "nonce": hexRandom(16),
		"issued_at":  wwap.FormatInstant(n.clock.Now()),
		"extensions": obj{extReconcile: recExt}, "critical_extensions": []any{extReconcile},
	}
	wantQuery, err := wwap.RecordDigest(findRec)
	if err != nil {
		return err
	}
	verifyFindReply := func(reply obj) error {
		foundRec, ok := reply["record"].(obj)
		if !ok {
			return dirset.ErrMalformed
		}
		if foundRec["issuer"] != rp.peer.ID || foundRec["query"] != wantQuery {
			return dirset.ErrBindingMismatch
		}
		if !sign {
			return nil
		}
		sigs, ok := foundRec["signatures"].([]any)
		if !ok || len(sigs) == 0 {
			return dirset.ErrInvalidSignature
		}
		pBytes, err := wwap.SignedBytes("wwap.found/1", foundRec)
		if err != nil {
			return err
		}
		sigJSON, err := wwap.Canonical(sigs)
		if err != nil {
			return err
		}
		evRaw, _ := reply["evidence"].(obj)
		return n.dirVerifyWithEvidence(rp.peer.ID, pBytes, sigJSON, evRaw)
	}

	callCtx := ctx
	if step.Kind == dirset.StepFetchMissing {
		p := purposeOf(ctx)
		p.room = int64(maxBytes) + reserve
		callCtx = withPurpose(ctx, p)
	}
	reply, rep, err := n.dirCallPeer(callCtx, rp.peer, "/wwap/v1/mesh/find", obj{"record": findRec, "evidence": emptyEvidence()}, sign, verifyFindReply)
	if err != nil {
		if wwap.CodeOf(err) == wwap.NotCurrent {
			return dirset.ErrSnapshotExpired
		}
		return err
	}
	foundRec, ok := reply["record"].(obj)
	if !ok {
		return dirset.ErrMalformed
	}
	fExt, _ := foundRec["extensions"].(obj)
	rExt, ok := fExt[extReconcile].(obj)
	if !ok {
		return dirset.ErrMalformed
	}
	snapID, e1 := parseDigestField(rExt, "snapshot")
	remCount, e2 := parseUintField(rExt, "count")
	remRoot, e3 := parseDigestField(rExt, "root")
	if err := cmp.Or(e1, e2, e3); err != nil {
		return err
	}
	expStr, _ := rExt["expires_at"].(string)
	snapExp, _ := wwap.ParseInstant(expStr)

	switch step.Kind {
	case dirset.StepOpenSnapshot:
		items, _ := foundRec["items"].([]any)
		more, _ := foundRec["more"].(bool)
		var inline []dirset.Digest
		if !more && uint64(len(items)) == remCount && len(items) <= dirset.LeafLimit {
			if inline, err = parseItemNames(items); err != nil {
				return err
			}
		}
		return sess.reconciler.ApplyOpenSnapshot(snapID, snapExp, remCount, remRoot, inline)

	case dirset.StepProbeChildren:
		rawChildren, ok := rExt["children"].([]any)
		if !ok || len(rawChildren) != 16 {
			return dirset.ErrMalformed
		}
		var children [16]dirset.ChildSummary
		for i := range 16 {
			cm, ok := rawChildren[i].(obj)
			if !ok {
				return dirset.ErrMalformed
			}
			regStr, ok := cm["region"].(string)
			if !ok {
				return dirset.ErrMalformed
			}
			cr, e1 := dirset.ParseRegion(regStr)
			cc, e2 := parseUintField(cm, "count")
			croot, e3 := parseDigestField(cm, "root")
			if err := cmp.Or(e1, e2, e3); err != nil {
				return err
			}
			children[i] = dirset.ChildSummary{Region: cr, Count: cc, Root: croot}
		}
		return sess.reconciler.ApplyProbeChildren(snapID, step.Region, children)

	case dirset.StepListRegion:
		items, _ := foundRec["items"].([]any)
		more, _ := foundRec["more"].(bool)
		nextCur, err := parseUintField(rExt, "cursor")
		if err != nil || nextCur > uint64(^uint32(0)) {
			return dirset.ErrMalformed
		}
		names, err := parseItemNames(items)
		if err != nil {
			return err
		}
		return sess.reconciler.ApplyListPage(dirset.ListPage{
			Snapshot: snapID, ExpiresAt: snapExp, TotalCount: remCount,
			NextOffset: uint32(nextCur), More: more, Names: names,
		})

	case dirset.StepFetchMissing:
		withArr, ok := reply["with"].([]any)
		if !ok && reply["with"] != nil {
			return dirset.ErrMalformed
		}
		records := make([]obj, 0, len(withArr))
		for _, x := range withArr {
			m, ok := x.(obj)
			if !ok {
				return dirset.ErrMalformed
			}
			records = append(records, m)
		}
		more, _ := foundRec["more"].(bool)
		if len(records) > len(step.FetchNames) {
			return dirset.ErrMalformed
		}
		evRaw, _ := reply["evidence"].(obj)
		var results []mesh.Result
		if len(records) > 0 {
			fromGroup := ""
			if rep != nil && rep.ip.IsValid() {
				fromGroup = mesh.Group("https", "", rep.ip)
			}
			n.dirLock(func() {
				now := n.clock.Now()
				results = n.hold.Offer(mesh.Put{Records: records, Evidence: evRaw}, fromGroup, now)
				for i, r := range results {
					if r.Status == "kept" && i < len(records) {
						if parsed, err := wwap.CheckRecord(records[i], ""); err == nil {
							n.arrivedLocked(parsed, fromGroup, now)
						}
					}
				}
				_ = n.dirSyncLocked(now)
			})
		}
		advanced := 0
		for i := range len(records) {
			if i >= len(results) || results[i].Name != step.FetchNames[i].String() {
				sess.reconciler.MarkFetched(advanced)
				return dirset.ErrBindingMismatch
			}
			res := results[i]
			switch {
			case res.Status == "kept" || res.Status == "known":
				advanced = i + 1
			case res.Code != nil && *res.Code == wwap.Busy:
				sess.reconciler.MarkFetched(advanced)
				return wwap.Refuse(wwap.Busy, "local store busy during reconcile fetch")
			case res.Code != nil && *res.Code == wwap.NotCurrent && res.Known != nil:
				advanced = i + 1
			default:
				sess.reconciler.MarkFetched(advanced)
				return dirset.ErrRecordRejected
			}
		}
		sess.reconciler.MarkFetched(advanced)
		if advanced < len(step.FetchNames) {
			if more && advanced > 0 {
				return nil
			}
			if more && advanced == 0 && (maxBytes == 0 || load.bytes.Load() > 0) {
				return errLimit
			}
			return dirset.ErrBindingMismatch
		}
	}
	return nil
}

func (n *Node) execOfferStep(ctx context.Context, rp rankedDirPeer, sess *dirPeerSession, step dirset.ReconcileStep) error {
	var records []any
	var offeredNames []string
	evOut := emptyEvidence()
	n.dirLock(func() {
		for _, nm := range step.OfferNames {
			raw, ok := n.hold.Get(nm.String())
			if !ok {
				break
			}
			recObj, err := wwap.ParseRecord(raw, dirset.ListingRecordType)
			if err != nil {
				break
			}
			records = append(records, recObj.Obj)
			offeredNames = append(offeredNames, nm.String())
			evOut = mergeEvidenceMaps(evOut, n.hold.EvidenceFor(recObj.Str("issuer")))
		}
	})
	if len(records) == 0 {
		return dirset.ErrSnapshotExpired
	}
	reply, _, err := n.dirCallPeer(ctx, rp.peer, "/wwap/v1/mesh/put", obj{
		"evidence": evOut, "records": records, "objects": []any{}, "receipt": false,
	}, !rp.pinned, nil)
	if err != nil {
		return err
	}
	rawResults, ok := reply["results"].([]any)
	if !ok || len(rawResults) < len(offeredNames) {
		return dirset.ErrMalformed
	}
	advanced := 0
	for i, wantName := range offeredNames {
		rm, ok := rawResults[i].(obj)
		if !ok {
			sess.reconciler.MarkOffered(advanced)
			return dirset.ErrMalformed
		}
		name, _ := rm["name"].(string)
		status, _ := rm["status"].(string)
		code, _ := rm["code"].(string)
		if name != wantName {
			sess.reconciler.MarkOffered(advanced)
			return dirset.ErrBindingMismatch
		}
		if status == "kept" || status == "known" || (code == wwap.NotCurrent && rm["known"] != nil) {
			advanced = i + 1
			continue
		}
		sess.reconciler.MarkOffered(advanced)
		if code == wwap.Busy {
			return wwap.Refuse(wwap.Busy, "remote directory busy during offer")
		}
		return dirset.ErrRecordRejected
	}
	sess.reconciler.MarkOffered(advanced)
	return nil
}

func (n *Node) exchangeHeadsWithPeer(ctx context.Context, p mesh.Peer, unpinned bool) ([]dirset.AuditResult, error) {
	arr, outEv := n.dirExportHeads()
	reply, _, err := n.dirCallPeer(ctx, p, "/wwap/v1/mesh/directory/heads", obj{"heads": arr, "evidence": outEv}, unpinned, nil)
	if err != nil {
		return nil, err
	}
	evRaw, _ := reply["evidence"].(obj)
	inHeads, _ := reply["heads"].([]any)
	results, _ := n.dirImportHeads(inHeads, evRaw, false)
	return results, nil
}

func dirHeadToObj(h dirset.DirectoryHead) (obj, error) {
	o, err := h.UnsignedObj()
	if err != nil {
		return nil, err
	}
	if len(h.Signature) > 0 {
		v, err := wwap.ParseStrict(h.Signature)
		if err != nil {
			return nil, err
		}
		o["signatures"] = v
	}
	return o, nil
}
