package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
)

type recordingClearer struct {
	calls atomic.Int32
	last  atomic.Int64
}

func (c *recordingClearer) clearStream(id quic.StreamID) {
	c.last.Store(int64(id))
	c.calls.Add(1)
}

type streamOnDoneContext struct {
	context.Context
	onDone func()
}

func (c *streamOnDoneContext) Done() <-chan struct{} {
	if c.onDone != nil {
		c.onDone()
	}
	return c.Context.Done()
}

func newTestStateTrackingStream(clearer streamClearer) *stateTrackingStream {
	return &stateTrackingStream{
		clearer: clearer,
		hasData: make(chan struct{}, 1),
	}
}

func TestStreamDatagramQueueCapacityAndFIFO(t *testing.T) {
	if streamDatagramQueueLen != 512 {
		t.Fatalf("streamDatagramQueueLen = %d, want 512", streamDatagramQueueLen)
	}
	s := newTestStateTrackingStream(&recordingClearer{})

	// Verify zero-length datagram is preserved alongside normal payloads.
	s.enqueueDatagram([]byte{})
	const extra = 25
	for i := 1; i < streamDatagramQueueLen+extra; i++ {
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, uint32(i))
		s.enqueueDatagram(buf)
	}
	if got := s.queue.Len(); got != streamDatagramQueueLen {
		t.Fatalf("queue.Len() = %d, want %d", got, streamDatagramQueueLen)
	}

	first, err := s.ReceiveDatagram(t.Context())
	if err != nil {
		t.Fatalf("ReceiveDatagram[0] error: %v", err)
	}
	if len(first) != 0 {
		t.Fatalf("ReceiveDatagram[0] = %x, want empty", first)
	}
	for i := 1; i < streamDatagramQueueLen; i++ {
		got, err := s.ReceiveDatagram(t.Context())
		if err != nil {
			t.Fatalf("ReceiveDatagram[%d] error: %v", i, err)
		}
		if len(got) != 4 || binary.BigEndian.Uint32(got) != uint32(i) {
			t.Fatalf("ReceiveDatagram[%d] = %x, want %d", i, got, i)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if got, err := s.ReceiveDatagram(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded after drain, got (%x, %v)", got, err)
	}
}

func TestStreamDatagramQueueWrapAroundAndGrow(t *testing.T) {
	s := newTestStateTrackingStream(&recordingClearer{})
	var nextWrite, nextRead uint32

	// Exercise growth while headPos != 0 as well as full-capacity wrap-around.
	steps := []struct{ push, pop int }{
		{16, 10},
		{24, 15},
		{100, 75},
		{streamDatagramQueueLen - 40, 200},
		{200, streamDatagramQueueLen - 100},
		{streamDatagramQueueLen - 100, streamDatagramQueueLen},
	}
	for stepIdx, step := range steps {
		for range step.push {
			buf := make([]byte, 4)
			binary.BigEndian.PutUint32(buf, nextWrite)
			s.enqueueDatagram(buf)
			nextWrite++
		}
		for range step.pop {
			got, err := s.ReceiveDatagram(t.Context())
			if err != nil {
				t.Fatalf("step %d ReceiveDatagram error: %v", stepIdx, err)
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
	if !s.queue.Empty() {
		t.Fatalf("queue not empty: len=%d", s.queue.Len())
	}
}

func TestStreamDatagramQueueWakeupAndStaleSignal(t *testing.T) {
	s := newTestStateTrackingStream(&recordingClearer{})

	// Inject a stale signal with an empty queue; receiver must consume it and
	// enter a second blocking select without returning prematurely.
	s.signalHasDatagram()

	var selectCalls atomic.Int32
	reenteredSelect := make(chan struct{})
	hookedCtx := &streamOnDoneContext{
		Context: t.Context(),
		onDone: func() {
			if selectCalls.Add(1) == 2 {
				close(reenteredSelect)
			}
		},
	}

	gotCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		d, err := s.ReceiveDatagram(hookedCtx)
		if err != nil {
			errCh <- err
			return
		}
		gotCh <- d
	}()

	select {
	case <-reenteredSelect:
	case d := <-gotCh:
		t.Fatalf("ReceiveDatagram returned prematurely on stale signal: %q", d)
	case err := <-errCh:
		t.Fatalf("ReceiveDatagram failed prematurely: %v", err)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ReceiveDatagram to consume stale signal and block")
	}

	want := []byte("woken-up")
	s.enqueueDatagram(want)
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	case err := <-errCh:
		t.Fatalf("ReceiveDatagram error: %v", err)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ReceiveDatagram")
	}
}

func TestStreamDatagramQueueCloseReceiveDrain(t *testing.T) {
	clearer := &recordingClearer{}
	// Use a real QUIC stream so s.StreamID() works when clearStream runs.
	clientStr, _ := newQUICStreamPair(t)
	s := newStateTrackingStream(clientStr, clearer, func([]byte, bool) error { return nil })

	s.enqueueDatagram([]byte("a"))
	s.enqueueDatagram([]byte("b"))

	firstErr := errors.New("receive closed")
	secondErr := errors.New("ignored second error")
	s.closeReceive(firstErr)
	s.closeReceive(secondErr)

	// Datagrams arriving after closeReceive must be dropped.
	s.enqueueDatagram([]byte("dropped-after-close"))

	for _, want := range []string{"a", "b"} {
		got, err := s.ReceiveDatagram(t.Context())
		if err != nil {
			t.Fatalf("ReceiveDatagram(%q) error: %v", want, err)
		}
		if string(got) != want {
			t.Fatalf("ReceiveDatagram = %q, want %q", got, want)
		}
	}
	for range 2 {
		got, err := s.ReceiveDatagram(t.Context())
		if !errors.Is(err, firstErr) || got != nil {
			t.Fatalf("after drain ReceiveDatagram = (%q, %v), want (nil, %v)", got, err, firstErr)
		}
	}

	if clearer.calls.Load() != 0 {
		t.Fatalf("clearStream called before send side closed: %d", clearer.calls.Load())
	}
	s.closeSend()
	s.closeSend()
	if clearer.calls.Load() != 1 {
		t.Fatalf("clearStream calls = %d, want 1", clearer.calls.Load())
	}
	if quic.StreamID(clearer.last.Load()) != clientStr.StreamID() {
		t.Fatalf("cleared stream ID = %d, want %d", clearer.last.Load(), clientStr.StreamID())
	}
}

func TestStreamDatagramQueueCancellation(t *testing.T) {
	s := newTestStateTrackingStream(&recordingClearer{})
	s.enqueueDatagram([]byte("kept"))

	preCanceled, cancel1 := context.WithCancelCause(t.Context())
	cause1 := errors.New("pre-canceled")
	cancel1(cause1)
	if got, err := s.ReceiveDatagram(preCanceled); !errors.Is(err, cause1) || got != nil {
		t.Fatalf("pre-canceled ReceiveDatagram = (%q, %v), want (nil, %v)", got, err, cause1)
	}
	got, err := s.ReceiveDatagram(t.Context())
	if err != nil || string(got) != "kept" {
		t.Fatalf("ReceiveDatagram after cancel = (%q, %v), want (\"kept\", nil)", got, err)
	}

	waitCtx, cancel2 := context.WithCancelCause(t.Context())
	cause2 := errors.New("canceled-waiting")
	enteredSelect := make(chan struct{})
	var notifyOnce sync.Once
	hookedCtx := &streamOnDoneContext{
		Context: waitCtx,
		onDone: func() {
			notifyOnce.Do(func() { close(enteredSelect) })
		},
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := s.ReceiveDatagram(hookedCtx)
		errCh <- err
	}()
	<-enteredSelect
	cancel2(cause2)
	if err := <-errCh; !errors.Is(err, cause2) {
		t.Fatalf("waiting ReceiveDatagram error = %v, want %v", err, cause2)
	}
}

func TestStreamDatagramQueueRejectDatagrams(t *testing.T) {
	t.Run("QueuedDatagramsClearedAndAborted", func(t *testing.T) {
		clientStr, serverStr := newQUICStreamPair(t)
		clearer := &recordingClearer{}
		s := newStateTrackingStream(serverStr, clearer, func([]byte, bool) error { return nil })

		s.enqueueDatagram([]byte("early-1"))
		s.enqueueDatagram([]byte("early-2"))
		s.RejectDatagrams()

		s.mx.Lock()
		empty := s.queue.Empty()
		s.mx.Unlock()
		if !empty {
			t.Fatal("queue was not cleared by RejectDatagrams")
		}

		// Peer should observe H3_DATAGRAM_ERROR reset on stream.
		_, err := clientStr.Read(make([]byte, 16))
		streamErr, ok := errors.AsType[*quic.StreamError](err)
		if !ok || streamErr.ErrorCode != quic.StreamErrorCode(ErrCodeDatagramError) {
			t.Fatalf("client Read error = %v, want StreamError(ErrCodeDatagramError)", err)
		}
	})

	t.Run("DatagramAfterRejectAbortsStream", func(t *testing.T) {
		clientStr, serverStr := newQUICStreamPair(t)
		s := newStateTrackingStream(serverStr, &recordingClearer{}, func([]byte, bool) error { return nil })

		s.RejectDatagrams()
		s.enqueueDatagram([]byte("forbidden"))

		_, err := clientStr.Read(make([]byte, 16))
		streamErr, ok := errors.AsType[*quic.StreamError](err)
		if !ok || streamErr.ErrorCode != quic.StreamErrorCode(ErrCodeDatagramError) {
			t.Fatalf("client Read error = %v, want StreamError(ErrCodeDatagramError)", err)
		}
	})

	t.Run("FinalSizeKnownDoesNotAbort", func(t *testing.T) {
		clientStr, serverStr := newQUICStreamPair(t)
		if err := clientStr.Close(); err != nil {
			t.Fatal(err)
		}
		// Drain FIN on serverStr so the receive final size is known before RejectDatagrams.
		buf := make([]byte, 1)
		if _, err := serverStr.Read(buf); err == nil {
			t.Fatal("expected EOF on closed client stream")
		}
		s := newStateTrackingStream(serverStr, &recordingClearer{}, func([]byte, bool) error { return nil })
		s.enqueueDatagram([]byte("late"))
		s.RejectDatagrams()

		if _, err := serverStr.Write([]byte("still-open")); err != nil {
			t.Fatalf("server Write failed unexpectedly after RejectDatagrams with known final size: %v", err)
		}
		got := make([]byte, 16)
		n, err := clientStr.Read(got)
		if err != nil || string(got[:n]) != "still-open" {
			t.Fatalf("client Read = (%q, %v), want (\"still-open\", nil)", got[:n], err)
		}
	})
}

func TestStreamDatagramQueueConcurrent(t *testing.T) {
	s := newTestStateTrackingStream(&recordingClearer{})
	closeErr := errors.New("stream closed")
	const total = streamDatagramQueueLen * 4

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range total {
			buf := make([]byte, 4)
			binary.BigEndian.PutUint32(buf, uint32(i))
			s.enqueueDatagram(buf)
		}
		s.closeReceive(closeErr)
	})

	var received int
	var last int64 = -1
	for {
		data, err := s.ReceiveDatagram(t.Context())
		if err != nil {
			if !errors.Is(err, closeErr) {
				t.Fatalf("unexpected ReceiveDatagram error: %v", err)
			}
			break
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
	if !s.queue.Empty() {
		t.Fatalf("queue not empty after close error: len=%d", s.queue.Len())
	}
}

func TestStreamDatagramQueueEndToEndBurstOver32(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	serverTLS := cert.TLS.Clone()
	cert.Close()
	serverTLS.NextProtos = []string{NextProtoH3}

	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	clientQ, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientQ.CloseWithError(0, "") })
	serverQ, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverQ.CloseWithError(0, "") })

	const burst = 128
	releaseReader := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(releaseReader) })
	defer releaseOnce()
	doneCh := make(chan error, 1)
	receivedCh := make(chan int, 1)

	srv := newRawServerConn(serverQ, true, 0, nil, nil, context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		str := w.(HTTPStreamer).HTTPStream()
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-releaseReader
		rctx, rcancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer rcancel()
		for i := range burst {
			d, err := str.ReceiveDatagram(rctx)
			if err != nil {
				doneCh <- err
				return
			}
			if len(d) != 4 || binary.BigEndian.Uint32(d) != uint32(i) {
				doneCh <- errors.New("unexpected datagram order or payload")
				return
			}
		}
		receivedCh <- burst
		doneCh <- nil
	}), 1<<20)
	if _, err := srv.openControlStream(&settingsFrame{
		Datagram:            true,
		ExtendedConnect:     true,
		MaxFieldSectionSize: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			str, err := serverQ.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go srv.HandleUnidirectionalStream(str)
		}
	}()
	go func() {
		str, err := serverQ.AcceptStream(ctx)
		if err != nil {
			return
		}
		go srv.HandleRequestStream(str)
	}()

	tr := &Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		EnableDatagrams: true,
	}
	t.Cleanup(func() { tr.Close() })
	cc := tr.NewClientConn(clientQ)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("client did not receive server SETTINGS")
	}

	reqStr, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodConnect, "https://localhost/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Proto = "connect-ip"
	if err := reqStr.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	resp, err := reqStr.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("ReadResponse = (%v, %v)", resp, err)
	}

	// Send a burst of 128 datagrams (4x the old 32-packet limit) before releasing the reader.
	var payload [4]byte
	for i := range burst {
		binary.BigEndian.PutUint32(payload[:], uint32(i))
		raw := quicvarint.Append(nil, uint64(reqStr.StreamID()/4))
		raw = append(raw, payload[:]...)
		if err := clientQ.SendDatagram(raw); err != nil {
			t.Fatal(err)
		}
	}
	// Wait until all 128 datagrams are buffered in the tracked stream queue.
	deadline := time.Now().Add(3 * time.Second)
	var maxQueued int
	for time.Now().Before(deadline) {
		srv.rawConn.streamMx.Lock()
		tracked := srv.rawConn.streams[reqStr.StreamID()]
		srv.rawConn.streamMx.Unlock()
		if tracked != nil {
			tracked.mx.Lock()
			queued := tracked.queue.Len()
			tracked.mx.Unlock()
			if queued > maxQueued {
				maxQueued = queued
			}
			if queued >= burst {
				break
			}
		}
		time.Sleep(time.Millisecond)
	}
	if maxQueued < burst {
		t.Fatalf("tracked stream buffered only %d/%d datagrams before timeout", maxQueued, burst)
	}
	releaseOnce()

	if err := <-doneCh; err != nil {
		t.Fatal(err)
	}
	if got := <-receivedCh; got != burst {
		t.Fatalf("received %d datagrams, want %d", got, burst)
	}
}

func TestStreamDatagramQueueSteadyStateAllocs(t *testing.T) {
	s := newTestStateTrackingStream(&recordingClearer{})
	ctx := context.Background()
	payload := []byte("steady-state")

	for range streamDatagramQueueLen {
		s.enqueueDatagram(payload)
	}
	for range streamDatagramQueueLen {
		if _, err := s.ReceiveDatagram(ctx); err != nil {
			t.Fatal(err)
		}
	}

	const batch = streamDatagramQueueLen * 2
	allocs := testing.AllocsPerRun(20, func() {
		for range batch {
			s.enqueueDatagram(payload)
			if _, err := s.ReceiveDatagram(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	if allocs != 0 {
		t.Fatalf("steady-state stream queue allocs per %d ops = %.1f, want 0", batch, allocs)
	}
}

func BenchmarkStreamDatagramQueue(b *testing.B) {
	s := newTestStateTrackingStream(&recordingClearer{})
	ctx := context.Background()
	payload := make([]byte, 1280)
	for range 64 {
		s.enqueueDatagram(payload)
	}
	for range 64 {
		if _, err := s.ReceiveDatagram(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		s.enqueueDatagram(payload)
		if _, err := s.ReceiveDatagram(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func newQUICStreamPair(t *testing.T) (*quic.Stream, *quic.Stream) {
	t.Helper()
	cert := httptest.NewTLSServer(nil)
	serverTLS := cert.TLS.Clone()
	cert.Close()
	serverTLS.NextProtos = []string{NextProtoH3}

	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	clientQ, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientQ.CloseWithError(0, "") })
	serverQ, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverQ.CloseWithError(0, "") })

	clientStr, err := clientQ.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientStr.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	serverStr, err := serverQ.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var initBuf [2]byte
	if _, err := serverStr.Read(initBuf[:]); err != nil {
		t.Fatal(err)
	}
	return clientStr, serverStr
}
