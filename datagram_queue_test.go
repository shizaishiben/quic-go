package quic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

type recordingQlogRecorder struct {
	mx     sync.Mutex
	events []qlogwriter.Event
}

func (r *recordingQlogRecorder) RecordEvent(ev qlogwriter.Event) {
	r.mx.Lock()
	r.events = append(r.events, ev)
	r.mx.Unlock()
}

func (r *recordingQlogRecorder) Close() error { return nil }

func (r *recordingQlogRecorder) snapshot() []qlogwriter.Event {
	r.mx.Lock()
	defer r.mx.Unlock()
	out := make([]qlogwriter.Event, len(r.events))
	copy(out, r.events)
	return out
}

type onDoneContext struct {
	context.Context
	onDone func()
}

func (c *onDoneContext) Done() <-chan struct{} {
	if c.onDone != nil {
		c.onDone()
	}
	return c.Context.Done()
}

func TestDatagramReceiveQueueFIFO(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	inputs := [][]byte{
		[]byte("first"),
		{}, // zero-length datagram must be preserved
		[]byte("third"),
	}
	for _, in := range inputs {
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: in})
	}
	for i, want := range inputs {
		got, err := q.Receive(t.Context())
		if err != nil {
			t.Fatalf("Receive[%d] error: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("Receive[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestDatagramReceiveQueueCapacity(t *testing.T) {
	if maxDatagramRcvQueueLen != 512 {
		t.Fatalf("maxDatagramRcvQueueLen = %d, want 512", maxDatagramRcvQueueLen)
	}
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	const extra = 17
	var buf [4]byte
	for i := range maxDatagramRcvQueueLen + extra {
		binary.BigEndian.PutUint32(buf[:], uint32(i))
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: buf[:]})
	}
	if got := q.rcvQueue.Len(); got != maxDatagramRcvQueueLen {
		t.Fatalf("rcvQueue.Len() = %d, want %d", got, maxDatagramRcvQueueLen)
	}
	for i := range maxDatagramRcvQueueLen {
		got, err := q.Receive(t.Context())
		if err != nil {
			t.Fatalf("Receive[%d] error: %v", i, err)
		}
		if len(got) != 4 || binary.BigEndian.Uint32(got) != uint32(i) {
			t.Fatalf("Receive[%d] = %x, want %d", i, got, i)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if got, err := q.Receive(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded after draining capacity, got (%x, %v)", got, err)
	}
}

func TestDatagramReceiveQueueWrapAround(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	var nextWrite, nextRead uint32
	var buf [4]byte

	// Exercise growth while wrapped as well as repeated wrap-around at full capacity.
	steps := []struct{ push, pop int }{
		{32, 20},
		{48, 30},
		{200, 150},
		{maxDatagramRcvQueueLen - 80, 200},
		{200, maxDatagramRcvQueueLen - 100},
		{maxDatagramRcvQueueLen - 100, maxDatagramRcvQueueLen},
	}
	for stepIdx, step := range steps {
		for range step.push {
			binary.BigEndian.PutUint32(buf[:], nextWrite)
			q.HandleDatagramFrame(&wire.DatagramFrame{Data: buf[:]})
			nextWrite++
		}
		for range step.pop {
			got, err := q.Receive(t.Context())
			if err != nil {
				t.Fatalf("step %d Receive error: %v", stepIdx, err)
			}
			if len(got) != 4 || binary.BigEndian.Uint32(got) != nextRead {
				t.Fatalf("step %d got %x, want %d", stepIdx, got, nextRead)
			}
			nextRead++
		}
	}
	if nextRead != nextWrite {
		t.Fatalf("nextRead=%d != nextWrite=%d", nextRead, nextWrite)
	}
	if !q.rcvQueue.Empty() {
		t.Fatalf("rcvQueue not empty: len=%d", q.rcvQueue.Len())
	}
}

func TestDatagramReceiveQueuePayloadOwnership(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	src := []byte("original-payload")
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: src})
	copy(src, "mutated!-payload")

	got, err := q.Receive(t.Context())
	if err != nil {
		t.Fatalf("Receive error: %v", err)
	}
	if string(got) != "original-payload" {
		t.Fatalf("got %q, want %q", got, "original-payload")
	}
}

func TestDatagramReceiveQueueDropLogging(t *testing.T) {
	rec := &recordingQlogRecorder{}
	q := newDatagramQueue(func() {}, utils.DefaultLogger, rec)
	payload := make([]byte, 120)
	for range maxDatagramRcvQueueLen {
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: payload})
	}
	if events := rec.snapshot(); len(events) != 0 {
		t.Fatalf("recorded %d drop events before queue filled", len(events))
	}
	overflow := make([]byte, 234)
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: overflow})

	events := rec.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	ev, ok := events[0].(qlog.DatagramDropped)
	if !ok {
		t.Fatalf("event type = %T, want qlog.DatagramDropped", events[0])
	}
	if ev.Direction != qlog.DirectionReceiving ||
		ev.Raw.Length != len(overflow) ||
		ev.Raw.PayloadLength != qlog.OmitLength ||
		ev.Trigger != "buffer_full" {
		t.Fatalf("unexpected qlog event: %+v", ev)
	}
}

func TestDatagramReceiveQueueDrainAfterClose(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("one")})
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("two")})

	closeErr := errors.New("connection closed")
	q.CloseWithError(closeErr)

	for _, want := range []string{"one", "two"} {
		got, err := q.Receive(t.Context())
		if err != nil {
			t.Fatalf("Receive(%q) error: %v", want, err)
		}
		if string(got) != want {
			t.Fatalf("Receive = %q, want %q", got, want)
		}
	}
	for range 2 {
		got, err := q.Receive(t.Context())
		if !errors.Is(err, closeErr) || got != nil {
			t.Fatalf("after drain Receive = (%q, %v), want (nil, %v)", got, err, closeErr)
		}
	}
}

func TestDatagramReceiveQueueCloseRace(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	closeErr := errors.New("closed right after final enqueue")

	var hooked bool
	ctx := &onDoneContext{
		Context: t.Context(),
		onDone: func() {
			if hooked {
				return
			}
			hooked = true
			// Runs right as Receive enters its blocking select after observing an empty queue.
			q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("final-packet")})
			// Drain h.rcvd so ONLY h.closed is selectable, deterministically exercising the race.
			select {
			case <-q.rcvd:
			default:
			}
			q.CloseWithError(closeErr)
		},
	}

	got, err := q.Receive(ctx)
	if err != nil {
		t.Fatalf("Receive dropped final packet on close race: err=%v", err)
	}
	if string(got) != "final-packet" {
		t.Fatalf("Receive = %q, want %q", got, "final-packet")
	}

	got, err = q.Receive(t.Context())
	if !errors.Is(err, closeErr) || got != nil {
		t.Fatalf("subsequent Receive = (%q, %v), want (nil, %v)", got, err, closeErr)
	}
}

func TestDatagramReceiveQueueCancellation(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)

	// Already canceled context takes precedence even when data is queued.
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("kept")})
	canceledCtx, cancel1 := context.WithCancelCause(t.Context())
	cause1 := errors.New("pre-canceled")
	cancel1(cause1)
	if got, err := q.Receive(canceledCtx); !errors.Is(err, cause1) || got != nil {
		t.Fatalf("pre-canceled Receive = (%q, %v), want (nil, %v)", got, err, cause1)
	}
	// Queued packet must still be intact.
	got, err := q.Receive(t.Context())
	if err != nil || string(got) != "kept" {
		t.Fatalf("Receive after pre-canceled = (%q, %v), want (\"kept\", nil)", got, err)
	}

	// Cancel while blocked waiting for data.
	waitCtx, cancel2 := context.WithCancelCause(t.Context())
	cause2 := errors.New("canceled-while-waiting")
	enteredSelect := make(chan struct{})
	var notifyOnce sync.Once
	hookedCtx := &onDoneContext{
		Context: waitCtx,
		onDone: func() {
			notifyOnce.Do(func() { close(enteredSelect) })
		},
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := q.Receive(hookedCtx)
		errCh <- err
	}()
	<-enteredSelect
	cancel2(cause2)
	if err := <-errCh; !errors.Is(err, cause2) {
		t.Fatalf("waiting Receive error = %v, want %v", err, cause2)
	}
}

func TestDatagramReceiveQueueConcurrent(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	closeErr := errors.New("done")
	const total = maxDatagramRcvQueueLen * 4

	var wg sync.WaitGroup
	wg.Go(func() {
		var buf [4]byte
		for i := range total {
			binary.BigEndian.PutUint32(buf[:], uint32(i))
			q.HandleDatagramFrame(&wire.DatagramFrame{Data: buf[:]})
		}
		q.CloseWithError(closeErr)
	})

	var received int
	var last int64 = -1
	for {
		data, err := q.Receive(t.Context())
		if err != nil {
			if !errors.Is(err, closeErr) {
				t.Fatalf("unexpected Receive error: %v", err)
			}
			break
		}
		if len(data) != 4 {
			t.Fatalf("unexpected payload len %d", len(data))
		}
		seq := int64(binary.BigEndian.Uint32(data))
		if seq <= last {
			t.Fatalf("out-of-order or duplicate sequence: %d after %d", seq, last)
		}
		last = seq
		received++
	}
	wg.Wait()
	if received == 0 {
		t.Fatal("received zero datagrams")
	}
	if !q.rcvQueue.Empty() {
		t.Fatalf("rcvQueue not empty after close error: len=%d", q.rcvQueue.Len())
	}
}

func TestDatagramReceiveQueueSteadyStateAllocs(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	ctx := context.Background()
	emptyFrame := &wire.DatagramFrame{Data: nil}

	// Warm up the ring buffer to full capacity and drain it.
	for range maxDatagramRcvQueueLen {
		q.HandleDatagramFrame(emptyFrame)
	}
	for range maxDatagramRcvQueueLen {
		if _, err := q.Receive(ctx); err != nil {
			t.Fatal(err)
		}
	}

	const batch = maxDatagramRcvQueueLen * 2
	allocs := testing.AllocsPerRun(20, func() {
		for range batch {
			q.HandleDatagramFrame(emptyFrame)
			if _, err := q.Receive(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	if allocs != 0 {
		t.Fatalf("steady-state queue allocs per %d ops = %.1f, want 0", batch, allocs)
	}
}

func BenchmarkDatagramReceiveQueue(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "EmptyPayload", size: 0},
		{name: "1280B", size: 1280},
	} {
		b.Run(tc.name, func(b *testing.B) {
			q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
			ctx := context.Background()
			frame := &wire.DatagramFrame{Data: make([]byte, tc.size)}
			// Warm up the ring storage.
			for range 64 {
				q.HandleDatagramFrame(frame)
			}
			for range 64 {
				if _, err := q.Receive(ctx); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				q.HandleDatagramFrame(frame)
				if _, err := q.Receive(ctx); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
