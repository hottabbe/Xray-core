// Run from the repository root: go run ./rust/crates/xrustcore-util/tests/fixtures/browser_h2.go
// Captures the Go reference's client frames using a loopback peer.
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/http2"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func capture(name string, transport *http2.Transport) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	socket, err := net.Dial("tcp", listener.Addr().String())
	check(err)
	defer socket.Close()
	peer, err := listener.Accept()
	check(err)
	defer peer.Close()
	check(peer.SetDeadline(time.Now().Add(5 * time.Second)))
	client, err := transport.NewClientConn(socket)
	check(err)
	preface := make([]byte, len(http2.ClientPreface))
	_, err = io.ReadFull(peer, preface)
	check(err)
	fmt.Printf("%s preface %x\n", name, preface)
	framer := http2.NewFramer(peer, peer)
	read := func() http2.Frame {
		frame, err := framer.ReadFrame()
		check(err)
		return frame
	}
	settings := read().(*http2.SettingsFrame)
	fmt.Printf("%s settings", name)
	check(settings.ForeachSetting(func(setting http2.Setting) error {
		fmt.Printf(" %d=%d", setting.ID, setting.Val)
		return nil
	}))
	fmt.Println()
	window := read().(*http2.WindowUpdateFrame)
	fmt.Printf("%s window %d %d\n", name, window.StreamID, window.Increment)
	check(framer.WriteSettings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 8192},
		http2.Setting{ID: 0xf00d, Val: 42}))
	check(framer.WriteSettingsAck())
	fmt.Printf("%s settings-ack %t\n", name, read().(*http2.SettingsFrame).IsAck())

	for range 2 {
		req, err := http.NewRequest("POST", "https://example.test/hello?x=1", strings.NewReader("abc"))
		check(err)
		req.Header.Set("Accept", "text/plain")
		req.Header.Set("Authorization", "Basic abc")
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("Cookie", "a=1; b=123456789012345678901234")
		req.Header.Set("Priority", "u=0, i")
		req.Header.Set("User-Agent", "fixture")
		req.Header.Set("X-Test", "~AA")
		done := make(chan error, 1)
		go func() {
			resp, err := client.RoundTrip(req)
			if err == nil {
				err = resp.Body.Close()
			}
			done <- err
		}()
		headers := read().(*http2.HeadersFrame)
		fmt.Printf("%s headers %d %t %t %d %d %x\n", name, headers.StreamID,
			headers.HasPriority(), headers.Priority.Exclusive, headers.Priority.StreamDep,
			headers.Priority.Weight, headers.HeaderBlockFragment())
		if transport.Browser == http2.Firefox {
			window := read().(*http2.WindowUpdateFrame)
			fmt.Printf("%s window %d %d\n", name, window.StreamID, window.Increment)
		}
		data := read().(*http2.DataFrame)
		if !data.StreamEnded() || string(data.Data()) != "abc" {
			panic("unexpected request body")
		}
		check(framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: headers.StreamID, EndHeaders: true, EndStream: true, BlockFragment: []byte{0x88},
		}))
		check(<-done)
	}
	check(framer.WriteSettingsAck())
	frame, err := framer.ReadFrame()
	if err == io.EOF {
		fmt.Printf("%s duplicate-ack eof\n", name)
	} else {
		check(err)
		goaway := frame.(*http2.GoAwayFrame)
		fmt.Printf("%s goaway %d %d %x\n", name, goaway.LastStreamID, goaway.ErrCode, goaway.DebugData())
	}
}

func main() {
	for _, profile := range []struct {
		name    string
		browser http2.Browser
	}{{"chromium", http2.Chromium}, {"firefox", http2.Firefox}, {"safari", http2.Safari}} {
		capture(profile.name, &http2.Transport{Browser: profile.browser})
	}
	capture("custom", &http2.Transport{Browser: http2.Chromium, HTTP2: &http.HTTP2Config{
		MaxEncoderHeaderTableSize: 16384, MaxDecoderHeaderTableSize: 2048,
		MaxReadFrameSize: 32768, MaxReceiveBufferPerConnection: 1048576, MaxReceiveBufferPerStream: 131072,
	}})
}
