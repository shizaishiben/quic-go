package http3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
)

func TestTransportDisableExtendedConnectCheck(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	for _, disableCheck := range []bool{false, true} {
		name := "default_enforced"
		if disableCheck {
			name = "disabled_allows_unadvertised"
		}
		t.Run(name, func(t *testing.T) {
			udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			tr := &quic.Transport{Conn: udpConn}
			tr.SetSingleUse(true)
			ln, err := tr.ListenEarly(&tls.Config{
				Certificates: []tls.Certificate{serverCert},
				NextProtos:   []string{NextProtoH3},
			}, &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 5 * time.Second})
			if err != nil {
				_ = tr.Close()
				_ = udpConn.Close()
				t.Fatal(err)
			}

			var wg sync.WaitGroup
			wg.Go(func() {
				conn, acceptErr := ln.Accept(context.Background())
				if acceptErr != nil {
					return
				}
				defer conn.CloseWithError(0, "")
				// Advertise DATAGRAM=1 only, intentionally omitting SETTINGS_ENABLE_CONNECT_PROTOCOL.
				ctrl, err := conn.OpenUniStream()
				if err != nil {
					return
				}
				var ctrlWire []byte
				ctrlWire = quicvarint.Append(ctrlWire, streamTypeControlStream)
				ctrlWire = (&settingsFrame{Datagram: true}).Append(ctrlWire)
				_, _ = ctrl.Write(ctrlWire)

				reqStream, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				hdr := make([]byte, 256)
				_, _ = reqStream.Read(hdr)
				respBlock := []byte{0x00, 0x00, 0xc0 | 25} // static :status 200
				var respFrame []byte
				respFrame = quicvarint.Append(respFrame, 0x01)
				respFrame = quicvarint.Append(respFrame, uint64(len(respBlock)))
				respFrame = append(respFrame, respBlock...)
				_, _ = reqStream.Write(respFrame)
				_, _ = io.Copy(io.Discard, reqStream)
			})
			t.Cleanup(func() {
				_ = ln.Close()
				_ = tr.Close()
				_ = udpConn.Close()
				wg.Wait()
			})

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			qConn, err := quic.DialAddr(ctx, udpConn.LocalAddr().String(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{NextProtoH3},
			}, &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			defer qConn.CloseWithError(0, "")

			h3Tr := &Transport{
				EnableDatagrams:             true,
				DisableExtendedConnectCheck: disableCheck,
			}
			h3Conn := h3Tr.NewClientConn(qConn)
			select {
			case <-h3Conn.ReceivedSettings():
			case <-ctx.Done():
				t.Fatal("timed out waiting for server settings")
			}
			if h3Conn.Settings().EnableExtendedConnect {
				t.Fatal("expected server EnableExtendedConnect=false")
			}

			stream, err := h3Conn.OpenRequestStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = stream.SendRequestHeader(&http.Request{
				Method: http.MethodConnect,
				Proto:  "cf-connect-ip",
				URL:    &url.URL{Scheme: "https", Host: "cloudflareaccess.com", Path: "/"},
				Host:   "cloudflareaccess.com",
				Header: http.Header{"Capsule-Protocol": []string{"?1"}},
			})
			if !disableCheck {
				if err == nil || !strings.Contains(err.Error(), "server didn't enable Extended CONNECT") {
					t.Fatalf("got err=%v, want server didn't enable Extended CONNECT", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("SendRequestHeader failed: %v", err)
			}
			rsp, err := stream.ReadResponse()
			if err != nil {
				t.Fatalf("ReadResponse failed: %v", err)
			}
			if rsp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", rsp.StatusCode)
			}
		})
	}
}
