package mesh

import (
	"slices"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// BookPaper is one public record of a book: a wwap.book, wwap.book-consent,
// wwap.turn, wwap.checkpoint or wwap.cosign. The caller checks the record
// and signing authority first, including the identity keys of LDG-020
// and LDG-061 or the lighter rule of LDG-059.
type BookPaper struct {
	Type          string
	Name          string
	Signer        string
	Book          string   // the book that it names, "" in the first wwap.book
	Term          uint64   // not in a consent
	Epoch         uint64   // checkpoint, turn or statement round
	Previous      string   // wwap.book: the record of the term before
	Of            string   // consent: the wwap.book record that it accepts
	Writers       []string // wwap.book
	Standby       []string
	StandbyQuorum int
	Rescue        *BookRescue
	fixed         string   // the settings that a promotion must preserve
	Members       []string // wwap.book
	Keeper        string   // wwap.book: keeper of the older ledger, when carried is set
	Quorum        int      // wwap.book
	Subject       string   // cosign: the record that the statement is about
	Kind          string   // cosign: which statement
	Size          uint64   // history named by a cosign
	Root          string
}

// takesPart: the signer is a writer or member in this wwap.book record.
func (p *BookPaper) takesPart(id string) bool {
	return slices.Contains(p.Writers, id) || slices.Contains(p.Members, id)
}

// shelfMost is the number of wwap.book records that a holder lists for one book. It is
// the limit of MSH-039 for one type and key. MSH-044 states none, and one identity can
// sign any number of terms for a book of its own.
const shelfMost = 1024

// Shelf holds the wwap.book records that a holder lists for one book.
type Shelf struct { // MSH-044
	Book     string                       // name of the book, the digest of its first record
	Terms    map[string]*BookPaper        // wwap.book records by name
	Consents map[string]map[string]string // book record: signer: consent name
}

func missingPaper(what string) error {
	return carryErr(wwap.EvidenceMissing, "the holder does not list %s", what)
}

// Admit decides whether a record may be listed under the name of this book. with
// holds the other records of the same put.
func (s *Shelf) Admit(p *BookPaper, with []*BookPaper) error { // MSH-044
	var err error
	switch p.Type {
	case "wwap.book":
		switch {
		case s.Terms[p.Name] != nil:
			return nil
		case p.Term == 0:
			err = s.admitFirst(p)
		default:
			err = s.admitTerm(p, with)
		}
		if err == nil && len(s.Terms) >= shelfMost {
			err = carryErr(wwap.Busy, "%d records of this book", len(s.Terms))
		}
		if err == nil {
			if s.Terms == nil {
				s.Terms = map[string]*BookPaper{}
			}
			s.Terms[p.Name] = p
		}
		return err
	case "wwap.book-consent":
		if err := s.admitConsent(p); err != nil {
			return err
		}
		// MSH-039 allows one consent of each signer for each term.
		if name := s.Consents[p.Of][p.Signer]; name != "" {
			if name == p.Name {
				return nil
			}
			return carryErr(wwap.Busy, "a second consent of this signer for one term")
		}
		for _, given := range s.Terms {
			if given.Type == "wwap.book-consent" && given.Of == p.Of && given.Signer == p.Signer {
				if given.Name == p.Name {
					return nil
				}
				return carryErr(wwap.Busy, "a second consent of this signer for one term")
			}
		}
		if s.Consents == nil {
			s.Consents = map[string]map[string]string{}
		}
		if s.Consents[p.Of] == nil {
			s.Consents[p.Of] = map[string]string{}
		}
		s.Consents[p.Of][p.Signer] = p.Name
		return nil
	case "wwap.turn", "wwap.checkpoint", "wwap.cosign":
		return s.admitStatement(p)
	}
	return carryErr(wwap.UnsupportedRecord, "%s is no record of a book", p.Type)
}

func (s *Shelf) admitFirst(p *BookPaper) error {
	if p.Name != s.Book {
		return carryErr(wwap.BindingMismatch, "the digest is not the name of the book")
	}
	if !p.takesPart(p.Signer) {
		return carryErr(wwap.NotAuthorized, "the signer is no writer or member")
	}
	return nil
}

// admitTerm: the term before is listed, and the consents came with the record.
func (s *Shelf) admitTerm(p *BookPaper, with []*BookPaper) error {
	if p.Book != s.Book {
		return carryErr(wwap.BindingMismatch, "a record of another book")
	}
	before := s.Terms[p.Previous]
	if before == nil {
		return missingPaper("the record of the term before")
	}
	if before.Type != "wwap.book" {
		return carryErr(wwap.BindingMismatch, "the record before is no wwap.book")
	}
	if p.Term != before.Term+1 {
		return carryErr(wwap.BindingMismatch, "term %d after term %d", p.Term, before.Term)
	}
	if !p.takesPart(p.Signer) && !before.takesPart(p.Signer) {
		return carryErr(wwap.NotAuthorized, "the signer is no writer or member")
	}
	consents := map[string]bool{}
	for _, c := range with {
		if c.Type == "wwap.book-consent" && c.Of == p.Name {
			consents[c.Signer] = true
		}
	}
	consents[p.Signer] = true // the issuer agrees by its signature (LDG-001)
	if p.Rescue != nil {
		return p.checkRescue(before, consents, with)
	}
	present := 0
	for _, id := range before.Members {
		if consents[id] {
			present++
		}
	}
	if present < before.Quorum { // LDG-020, point 2
		return missingPaper("the consents of enough present members")
	}
	required := p.participants()
	if promoted := p.promotion(before); promoted != "" {
		required = []string{promoted}
	}
	for _, id := range required {
		if !consents[id] {
			return missingPaper("the consent of a participant in the new term")
		}
	}
	return nil
}

func (s *Shelf) admitConsent(p *BookPaper) error {
	book := s.Terms[p.Of]
	if book == nil {
		return missingPaper("the book record that this accepts")
	}
	if book.Type != "wwap.book" {
		return carryErr(wwap.BindingMismatch, "the accepted record is no wwap.book")
	}
	before := s.Terms[book.Previous]
	if before != nil && before.Type != "wwap.book" {
		before = nil
	}
	if book.takesPart(p.Signer) || slices.Contains(book.Standby, p.Signer) || book.Keeper == p.Signer && book.Keeper != "" || before != nil && slices.Contains(before.Members, p.Signer) {
		return nil
	}
	return carryErr(wwap.NotAuthorized, "the signer has no part in this term or the one before")
}

func (s *Shelf) admitStatement(p *BookPaper) error {
	if p.Book != s.Book {
		return carryErr(wwap.BindingMismatch, "a record of another book")
	}
	listed, part := false, false
	for _, b := range s.Terms {
		if b.Type != "wwap.book" || b.Term != p.Term {
			continue
		}
		listed = true
		allowed := b.Writers
		if p.Type == "wwap.cosign" {
			allowed = b.Members
			if p.Kind == "rescue" || p.Kind == "rescue-seen" {
				allowed = b.Standby
			}
		}
		part = part || slices.Contains(allowed, p.Signer)
	}
	if !listed {
		return missingPaper("the book record of this term")
	}
	if !part {
		return carryErr(wwap.NotAuthorized, "the signer has no such role in this term")
	}
	return nil
}

// Covered tells whether the writer and a quorum of the members of its term signed
// a checkpoint (LDG-012). Where no turn of its epoch is listed, the quorum proves the writer too (LDG-013).
func (s *Shelf) Covered(checkpoint *BookPaper, cosigns []*BookPaper) bool { // MSH-044, MSH-065
	if checkpoint == nil || checkpoint.Type != "wwap.checkpoint" || checkpoint.Book != s.Book {
		return false
	}
	for _, book := range s.Terms {
		if book.Type != "wwap.book" || book.Term != checkpoint.Term || book.Quorum < 1 || !slices.Contains(book.Writers, checkpoint.Signer) {
			continue
		}
		signed := map[string]bool{}
		for _, c := range cosigns {
			if c.Type == "wwap.cosign" && c.Kind == "checkpoint" && c.Subject == checkpoint.Name && c.Book == s.Book && c.Term == book.Term && slices.Contains(book.Members, c.Signer) {
				signed[c.Signer] = true
			}
		}
		if len(signed) >= book.Quorum && !s.anotherWrites(book, checkpoint) {
			return true
		}
	}
	return false
}

// anotherWrites tells whether the epoch of a checkpoint is known to have another writer (LDG-012, LDG-015).
func (s *Shelf) anotherWrites(book, checkpoint *BookPaper) bool {
	if checkpoint.Epoch == 0 {
		return checkpoint.Signer != book.Writers[0]
	}
	other := false
	for _, turn := range s.Terms {
		if turn.Type == "wwap.turn" && turn.Term == checkpoint.Term && turn.Epoch == checkpoint.Epoch {
			if turn.Signer == checkpoint.Signer {
				return false
			}
			other = true
		}
	}
	return other
}

// forget gives the place of a consent back that was not stored.
func (s *Shelf) forget(p *BookPaper) {
	if s.Consents[p.Of][p.Signer] == p.Name {
		delete(s.Consents[p.Of], p.Signer)
	}
}

// PaperOf reads the members that MSH-044 needs from a record of a book. mesh.md
// does not define these records. The names of the members come from the vectors.
func PaperOf(r map[string]any) (*BookPaper, error) {
	name, err := wwap.RecordDigest(r)
	if err != nil {
		return nil, err
	}
	p := &BookPaper{Name: name}
	p.Type, _ = r["type"].(string)
	if p.Signer, _ = r["issuer"].(string); p.Signer == "" {
		p.Signer, _ = r["writer"].(string) // of a checkpoint
	}
	p.Book, _ = r["book"].(string)
	p.Previous, _ = r["previous"].(string)
	p.Of, _ = r["book_record"].(string)
	p.Subject, _ = r["subject"].(string)
	p.Kind, _ = r["statement"].(string)
	p.Writers, p.Members = textList(r["writers"]), textList(r["members"])
	if carried, ok := r["carried"].(map[string]any); ok {
		p.Keeper, _ = carried["keeper"].(string)
	}
	q, _ := r["quorum"].(int64)
	p.Quorum = int(q)
	if p.Type == "wwap.book" && (q < 1 || q > int64(len(p.Members)) || repeats(p.Members)) {
		return nil, carryErr(wwap.Malformed, "a quorum of %d among %d members", q, len(p.Members))
	}
	if p.Type == "wwap.book" {
		if err := p.readSettings(r); err != nil {
			return nil, err
		}
	}
	if p.Type != "wwap.book-consent" {
		p.Term, err = counterOf(r["term"])
	}
	if err == nil && p.Type == "wwap.cosign" && (p.Kind == "stop" || p.Kind == "rescue" || p.Kind == "rescue-seen") {
		p.Size, err = counterOf(r["size"])
		p.Root, _ = r["root"].(string)
		if err == nil {
			p.Epoch, err = counterOf(r["epoch"])
		}
	}
	if err == nil && (p.Type == "wwap.turn" || p.Type == "wwap.checkpoint") {
		p.Epoch, err = counterOf(r["epoch"])
	}
	return p, err
}

// repeats: one consent of a member that is named twice would count twice.
func repeats(names []string) bool {
	return len(slices.Compact(slices.Sorted(slices.Values(names)))) != len(names)
}

func textList(v any) (out []string) {
	a, _ := v.([]any)
	for _, x := range a {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
