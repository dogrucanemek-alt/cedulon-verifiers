package cedulon

import "testing"

// A protected header key of a type that is neither an integer nor text is not
// a profile label: it is refused, and it never takes the verifier down.
func TestLabelsWithinRefusesOtherKeyTypes(t *testing.T) {
	allowed := map[any]bool{int64(1): true, pairLabel: true}
	for _, key := range []any{[]byte{0}, []any{int64(1)}, Map{}, true, nil} {
		if labelsWithin(Map{{Key: int64(1), Value: int64(-50)}, {Key: key, Value: int64(1)}}, allowed) {
			t.Errorf("key %#v was accepted", key)
		}
	}
	if !labelsWithin(Map{{Key: int64(1), Value: int64(-50)}, {Key: pairLabel, Value: []any{}}}, allowed) {
		t.Error("the profile's own labels were refused")
	}
}
