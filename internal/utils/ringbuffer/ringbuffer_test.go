package ringbuffer

import "testing"

func TestRingBufferPopFrontClearsSlot(t *testing.T) {
	var rb RingBuffer[[]byte]
	rb.Init(4)

	// Push 3, pop 2 -> headPos == 2.
	for i := range 3 {
		rb.PushBack([]byte{byte(i)})
	}
	for i := range 2 {
		got := rb.PopFront()
		if len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("PopFront[%d] = %v, want [%d]", i, got, i)
		}
		backing := rb.ring[:cap(rb.ring)]
		if backing[i] != nil {
			t.Fatalf("slot %d not cleared after PopFront", i)
		}
	}

	// Push 3 more to wrap around, then pop all and verify every vacated slot is nil.
	for i := 3; i < 6; i++ {
		rb.PushBack([]byte{byte(i)})
	}
	for i := 2; i < 6; i++ {
		pos := rb.headPos
		got := rb.PopFront()
		if len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("wrapped PopFront[%d] = %v, want [%d]", i, got, i)
		}
		backing := rb.ring[:cap(rb.ring)]
		if backing[pos] != nil {
			t.Fatalf("wrapped slot %d not cleared after PopFront", pos)
		}
	}
	if !rb.Empty() {
		t.Fatalf("expected empty ring buffer, len=%d", rb.Len())
	}
}
