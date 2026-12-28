package onion

import (
	"context"
	"errors"
	"testing"
)

func TestInvalidPinLengths(t *testing.T) {
	for _, length := range []int{0, 63, 65} {
		d, _ := pipeDialer(nil, goodServer(nil))
		d.CheckRecord = func(context.Context, string) ([][]byte, bool, error) {
			return [][]byte{make([]byte, length)}, true, nil
		}
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrInvalidPin) {
			t.Errorf("pin length %d error = %v", length, err)
		}
	}
}
