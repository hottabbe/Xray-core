package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func readParityCases[T any](t *testing.T, name string) []T {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []T
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

type parityDispatcher struct {
	routing.Dispatcher
	link *buf.Link
}

func (d parityDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return d.link, nil
}

// This invokes the production plain handler, including task.Run, Request.Write,
// the verbatim first-1xx forwarding, and Response.Write.
func TestPlainHTTPParity(t *testing.T) {
	for _, c := range readParityCases[struct {
		Name, Request, OriginReply, OriginRequest, Reply string
		Reusable                                         bool
	}](t, "plain_parity") {
		t.Run(c.Name, func(t *testing.T) {
			request, err := http.ReadRequest(bufio.NewReader(strings.NewReader(c.Request)))
			if err != nil {
				t.Fatal(err)
			}
			var upstream, downstream bytes.Buffer
			dispatcher := parityDispatcher{link: &buf.Link{
				Reader: buf.NewReader(strings.NewReader(c.OriginReply)),
				Writer: buf.NewWriter(&upstream),
			}}
			server := Server{config: &ServerConfig{}}
			err = server.handlePlainHTTP(t.Context(), request, &downstream,
				net.TCPDestination(net.LocalHostIP, 80), dispatcher)
			if want := c.Reusable; (err == errWaitAnother) != want || (err != nil && err != errWaitAnother) {
				t.Fatalf("reusable=%t: %v", want, err)
			}
			if got := upstream.String(); got != c.OriginRequest {
				t.Errorf("origin request:\ngot  %q\nwant %q", got, c.OriginRequest)
			}
			if got := downstream.String(); got != c.Reply {
				t.Errorf("client reply:\ngot  %q\nwant %q", got, c.Reply)
			}
		})
	}
}

func TestHTTPHeaderTemplateParity(t *testing.T) {
	for _, c := range readParityCases[struct {
		Name, Source, Target, Template, Value string
		Error                                 bool
	}](t, "header_template") {
		t.Run(c.Name, func(t *testing.T) {
			target, err := net.ParseDestination(c.Target)
			if err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: target}})
			if c.Source != "" {
				source, err := net.ParseDestination(c.Source)
				if err != nil {
					t.Fatal(err)
				}
				ctx = session.ContextWithInbound(ctx, &session.Inbound{Source: source})
			}
			headers, err := fillRequestHeader(ctx, []*Header{{Key: "X-Parity", Value: c.Template}})
			if c.Error {
				if err == nil {
					t.Fatalf("expected a template error; got %q", headers[0].Value)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := headers[0].Value; got != c.Value {
				t.Fatalf("got %q; want %q", got, c.Value)
			}
		})
	}
}
