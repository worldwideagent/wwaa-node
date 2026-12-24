package wwap

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

// TestPatternsByHand compares the matchers written by hand with Go's regexp on short
// random texts, and on the limits of their counts.
func TestPatternsByHand(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	letters := []rune("aZz09.:/-+_~!@ \u007f\u00e9\n")
	in := []string{"", "a:", ":a", "a:" + strings.Repeat("!", 250), "a:" + strings.Repeat("!", 251), "a:" + strings.Repeat("b", 251), "a1:b:c", "http://x"}
	for range 200000 {
		s := make([]rune, rnd.IntN(7))
		for i := range s {
			s[i] = letters[rnd.IntN(len(letters))]
		}
		in = append(in, string(s))
	}
	for _, p := range []string{namePattern, "^[A-Za-z0-9._~-]{1,128}$", "^[A-Za-z0-9_-]+$", "^[!-~]{1,512}$", "^[A-Za-z0-9:._-]{3,128}$"} {
		re, good := regexp.MustCompile(p), 0
		for _, s := range in {
			want := re.MatchString(s)
			if pattern(p)(s) != want {
				t.Fatalf("%s %q: not %v", p, s, want)
			}
			if want {
				good++
			}
		}
		if good < 100 {
			t.Errorf("only %d texts match %s", good, p)
		}
	}
	for n, want := range map[int]bool{0: false, 1: true, 66475: true, 66476: false} {
		if pattern("^[A-Za-z0-9_-]{1,66475}$")(strings.Repeat("a", n)) != want {
			t.Errorf("%d characters: not %v", n, want)
		}
	}
	if schemaDocs()[coreURN]["name"].(map[string]any)["pattern"] != namePattern {
		t.Error("the schema has another pattern for a name, so isName is not used")
	}
}
