// Copyright 2026 Docker, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package keychain

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"

	kc "github.com/docker/secrets-engine/store/keychain/internal/go-keychain/secretservice"
)

func TestOperationServiceHandshake(t *testing.T) {
	for _, stage := range []string{"Auth", "Hello", "AddMatch", "Auth deadline", "ready"} {
		t.Run(stage, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			t.Cleanup(func() { _ = listener.Close() })
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", fmt.Sprintf("tcp:host=127.0.0.1,port=%d", listener.Addr().(*net.TCPAddr).Port))
			watchdog := time.Now().Add(10 * time.Second)
			require.NoError(t, listener.SetDeadline(watchdog))

			ctx, cancel := context.WithCancel(t.Context())
			if stage == "Auth deadline" {
				var cancelDeadline context.CancelFunc
				ctx, cancelDeadline = context.WithTimeout(ctx, 2*time.Second)
				defer cancelDeadline()
			}
			defer cancel()
			var svc secretService
			var setupErr error
			done := make(chan struct{})
			go func() {
				svc, setupErr = operationService(ctx)
				close(done)
			}()
			t.Cleanup(func() {
				<-done
				if svc != nil {
					_ = svc.Close()
				}
			})

			peer, err := listener.Accept()
			require.NoError(t, err)
			t.Cleanup(func() { _ = peer.Close() })
			require.NoError(t, peer.SetDeadline(watchdog))
			in := bufio.NewReader(peer)
			line := func() string {
				v, err := in.ReadString('\n')
				require.NoError(t, err)
				return v
			}
			stall := func() {
				wantErr := context.Canceled
				if stage == "Auth deadline" {
					wantErr = context.DeadlineExceeded
				} else {
					cancel()
				}
				_, err := in.ReadByte()
				require.ErrorIs(t, err, io.EOF, "the stalled peer must see its connection close")
				<-done
				require.ErrorIs(t, setupErr, wantErr)
				require.Nil(t, svc)
			}

			require.Equal(t, "\x00AUTH\r\n", line())
			if stage == "Auth" || stage == "Auth deadline" {
				stall()
				return
			}
			_, err = io.WriteString(peer, "REJECTED EXTERNAL\r\n")
			require.NoError(t, err)
			require.Equal(t, "AUTH EXTERNAL\r\n", line())
			_, err = io.WriteString(peer, "OK 0123456789abcdef0123456789abcdef\r\n")
			require.NoError(t, err)
			require.Equal(t, "BEGIN\r\n", line())

			for _, member := range []string{"Hello", "AddMatch"} {
				req := readBusRequest(t, in, member)
				if stage == member {
					stall()
					return
				}
				if member == "Hello" {
					replyToBusRequest(t, peer, req, ":1.1")
				} else {
					replyToBusRequest(t, peer, req)
				}
			}
			<-done
			require.NoError(t, setupErr)
			cancel()

			closed := make(chan struct{})
			go func() {
				svc.CloseSession(&kc.Session{Path: "/session"})
				close(closed)
			}()
			req := readBusRequest(t, in, "Close")
			replyToBusRequest(t, peer, req)
			<-closed
		})
	}
}

func readBusRequest(t *testing.T, r io.Reader, member string) *dbus.Message {
	t.Helper()
	msg, err := dbus.DecodeMessage(r)
	require.NoError(t, err)
	require.Equal(t, member, msg.Headers[dbus.FieldMember].Value())
	return msg
}

func replyToBusRequest(t *testing.T, w io.Writer, req *dbus.Message, body ...any) {
	t.Helper()
	reply := dbus.Message{
		Type: dbus.TypeMethodReply,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(req.Serial()),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(body...)),
		},
		Body: body,
	}
	require.NoError(t, reply.EncodeTo(w, binary.LittleEndian))
}

func TestOperationServiceRejectsExpiredContextBeforeDial(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/no-such-bus")
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	svc, err := operationService(ctx)
	require.Nil(t, svc)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
