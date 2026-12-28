package mesh

import (
	"slices"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestLightChangeOfWriters(t *testing.T) {
	first := &BookPaper{Type: "wwap.book", Name: "base", Signer: "a", Members: []string{"a", "b", "c", "d"}, Writers: []string{"a", "d", "b", "s"},
		Standby: []string{"s", "t", "u", "v", "w"}, Quorum: 3, StandbyQuorum: 3, fixed: "unchanged"}
	change := &BookPaper{Type: "wwap.book", Name: "next", Book: first.Name, Previous: first.Name, Term: 1, Signer: "a",
		Members: []string{"a", "b", "c", "s"}, Writers: []string{"a", "s", "b"}, Standby: []string{"t", "u", "v", "w"},
		Quorum: 3, StandbyQuorum: 3, fixed: first.fixed}
	var consents []*BookPaper
	for _, id := range []string{"s", "b", "c"} {
		consents = append(consents, &BookPaper{Type: "wwap.book-consent", Of: change.Name, Signer: id})
	}
	check := func(p BookPaper, want string) {
		t.Helper()
		h := &Shelf{Book: first.Name, Terms: map[string]*BookPaper{first.Name: first}}
		err := h.Admit(&p, consents)
		if want == "" && err != nil || want != "" && wwap.CodeOf(err) != want {
			t.Fatalf("writers %v, got %v, want %s", p.Writers, err, want)
		}
	}
	check(*change, "")
	other := *change
	other.Writers = []string{"a", "b", "s"}
	check(other, wwap.EvidenceMissing)
	other = *change
	other.fixed = "different rules"
	check(other, wwap.EvidenceMissing)
	consents = consents[1:]
	check(*change, wwap.EvidenceMissing)
}

func TestRescueNeedsOneStandbyRound(t *testing.T) {
	first := &BookPaper{Type: "wwap.book", Name: "base", Signer: "a", Members: []string{"a", "b", "c", "d"}, Writers: []string{"a", "b"},
		Standby: []string{"s", "t", "u", "v"}, Quorum: 3, StandbyQuorum: 3}
	rescue := &BookPaper{Type: "wwap.book", Name: "rescue", Book: first.Name, Previous: first.Name, Term: 1, Signer: "a",
		Members: []string{"a", "b", "s", "t"}, Writers: []string{"a", "b"}, Quorum: 3, Rescue: &BookRescue{Size: 7, Root: "history", OldMembers: []string{"a", "c"}}}
	vote := func(kind, id string, round uint64) *BookPaper {
		return &BookPaper{Type: "wwap.cosign", Subject: rescue.Name, Book: first.Name, Size: 7, Root: "history", Signer: id, Kind: kind, Epoch: round}
	}
	with := []*BookPaper{vote("stop", "a", 0), vote("stop", "c", 0), vote("rescue", "s", 4), vote("rescue", "t", 4)}
	for _, id := range []string{"s", "t", "b"} {
		with = append(with, &BookPaper{Type: "wwap.book-consent", Of: rescue.Name, Signer: id})
	}
	check := func(last *BookPaper, ok bool) {
		t.Helper()
		h := &Shelf{Book: first.Name, Terms: map[string]*BookPaper{first.Name: first}}
		all := append(slices.Clone(with), last)
		slices.Reverse(all)
		err := h.Admit(rescue, all)
		if ok && err != nil || !ok && wwap.CodeOf(err) != wwap.EvidenceMissing || (h.Terms[rescue.Name] != nil) != ok {
			t.Fatalf("last vote %+v, got %v, want listed %v", last, err, ok)
		}
	}
	check(vote("rescue", "s", 4), false)
	check(vote("rescue", "u", 5), false)
	check(vote("rescue-seen", "u", 4), false)
	wrong := vote("rescue", "u", 4)
	wrong.Book = "another"
	check(wrong, false)
	wrong = vote("rescue", "u", 4)
	wrong.Root = "different"
	check(wrong, false)
	check(vote("rescue", "u", 4), true)
}
