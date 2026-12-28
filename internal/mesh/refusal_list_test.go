package mesh

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestRefusalListFile(t *testing.T) {
	line := func(class string, at time.Time) []byte {
		b, err := wwap.Canonical(obj{"about": obj{"object": nameFor("listed")}, "class": class, "until": wwap.FormatInstant(at)})
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	end := testStart.Add(400 * 24 * time.Hour)
	one := line("fraud", end)
	two := line("private-data", end)
	both := bytes.Join([][]byte{one, two}, nil)
	if entries, err := ReadRefusalList(nil, both); err != nil || len(entries) != 2 || entries[1].About.Object != nameFor("listed") || !entries[1].Until.Equal(end) {
		t.Fatalf("%v %v", entries, err)
	}
	for _, bad := range [][]byte{bytes.Join([][]byte{two, one}, nil), bytes.Repeat(one, 2), both[:len(both)-1], append(bytes.Clone(one), '\n'), line("unregistered", end)} {
		if entries, err := ReadRefusalList(nil, bad); len(entries) != 0 || wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("accepted part of a bad list: %v %v", entries, err)
		}
	}

	if entries, err := ReadRefusalList(announceList(nil), nil); err != nil || len(entries) != 0 {
		t.Fatal(err)
	}
	if entries, err := ReadRefusalList(announceList(one), one); err != nil || len(entries) != 1 {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{both, line("fraud", end.Add(time.Second))} {
		if entries, err := ReadRefusalList(announceList(bad), bad); wwap.CodeOf(err) != wwap.Malformed || len(entries) != 0 {
			t.Fatalf("invalid publication: %v %v", entries, err)
		}
	}
	file := announceList(one)
	file["extensions"].(obj)[wwap.ExtRefusalList].(obj)["root"] = nameFor("other root")
	if _, err := ReadRefusalList(file, one); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatal(err)
	}
}

func announceList(b []byte) obj {
	list := plainListing(nameFor("issuer"), "list", "/lists/refusals", nameFor("node"), testStart)
	list["kind"], list["summary"] = "module", "Withdrawn inventory, removed on return to stock."
	var pointer any
	if len(b) > 0 {
		f, _ := FileOf(b)
		pointer = obj{"name": f.Name, "root": f.Root, "count": strconv.FormatUint(f.Count, 10), "size": strconv.FormatUint(f.Size, 10)}
	}
	list["extensions"] = obj{wwap.ExtRefusalList: pointer, wwap.ExtContact: []any{"mailto:contact@example.org"}}
	return formSigned(list, "AAAA")
}
