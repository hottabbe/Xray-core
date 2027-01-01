// Run from the repository root with: go run ./rust/crates/xrustcore-transport/tests/browser_dialer/go_probe.go
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func check(got, want any) {
	if !reflect.DeepEqual(got, want) {
		panic(fmt.Sprintf("got %#v, want %#v", got, want))
	}
}

func main() {
	deadline := time.AfterFunc(15*time.Second, func() {
		fmt.Fprintln(os.Stderr, "Go browser dialer probe timed out")
		os.Exit(1)
	})
	defer deadline.Stop()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	addr := listener.Addr().String()
	must(listener.Close())
	must(os.Setenv("xray.browser.dialer", addr))
	browser_dialer.Reload()
	defer func() {
		must(os.Unsetenv("xray.browser.dialer"))
		browser_dialer.Reload()
	}()

	httpClient := &http.Client{Timeout: time.Second}
	var response *http.Response
	for {
		response, err = httpClient.Get("http://" + addr)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	html, err := io.ReadAll(response.Body)
	must(err)
	must(response.Body.Close())
	token := regexp.MustCompile(`/websocket\?token=([^"]+)`).FindSubmatch(html)[1]
	wsURL := "ws://" + addr + "/websocket?token=" + string(token)

	job := func(want string) *websocket.Conn {
		ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		must(err)
		must(ws.SetReadDeadline(time.Now().Add(5 * time.Second)))
		message, data, err := ws.ReadMessage()
		must(err)
		check(message, websocket.TextMessage)
		var got, expected any
		must(json.Unmarshal(data, &got))
		must(json.Unmarshal([]byte(want), &expected))
		check(got, expected)
		fmt.Println(string(data))
		return ws
	}

	done := make(chan error, 1)
	go func() {
		conn, err := browser_dialer.DialGet("https://edge.test:8443/get/?q=edge",
			http.Header{"Referer": {"https://edge.test:8443/get/?x_padding=XXXXX"}, "X-Custom": {"one", "two"}},
			[]*http.Cookie{{Name: "dup", Value: "one"}, {Name: "dup", Value: "two"}})
		if err == nil {
			_, data, readErr := conn.ReadMessage()
			must(readErr)
			check(string(data), "downlink")
			must(conn.Close())
		}
		done <- err
	}()
	ws := job(`{"method":"GET","url":"https://edge.test:8443/get/?q=edge","extra":{"referrer":"https://edge.test:8443/get/?x_padding=XXXXX","headers":{"X-Custom":"one"},"cookies":{"dup":"two"}},"streamResponse":true}`)
	must(ws.WriteMessage(websocket.BinaryMessage, []byte("ok"))) // Go accepts binary ACK.
	must(ws.WriteMessage(websocket.BinaryMessage, []byte("downlink")))
	must(<-done)
	must(ws.Close())

	go func() {
		done <- browser_dialer.DialPacket("PUT", "http://primary.test/put/session/0",
			http.Header{"X-Custom": {"one"}}, nil, []byte("payload"))
	}()
	ws = job(`{"method":"PUT","url":"http://primary.test/put/session/0","extra":{"headers":{"X-Custom":"one"}},"streamResponse":false}`)
	must(ws.WriteMessage(websocket.TextMessage, []byte("ok")))
	message, data, err := ws.ReadMessage()
	must(err)
	check(message, websocket.BinaryMessage)
	check(string(data), "payload")
	must(ws.WriteMessage(websocket.TextMessage, []byte("fail")))
	check((<-done).Error(), "transport/internet/browser_dialer: fail")
	must(ws.Close())

	go func() {
		conn, err := browser_dialer.DialWS("wss://edge.test:8443/socket", []byte{251, 255})
		if err == nil {
			must(conn.Close())
		}
		done <- err
	}()
	ws = job(`{"method":"WS","url":"wss://edge.test:8443/socket","extra":{"protocol":"-_8"},"streamResponse":true}`)
	must(ws.WriteMessage(websocket.TextMessage, []byte("ok")))
	must(<-done)
	must(ws.Close())

	client := &splithttp.BrowserDialerClient{}
	for _, uploadOnly := range []bool{false, true} {
		_, _, _, err := client.OpenStream(context.Background(), "https://edge.test", "", bytes.NewReader(nil), uploadOnly)
		check(strings.TrimSpace(err.Error()), "transport/internet/splithttp: bidirectional streaming for browser dialer not implemented yet")
		fmt.Printf("Go streaming rejection: uploadOnly=%v\n", uploadOnly)
	}
}
