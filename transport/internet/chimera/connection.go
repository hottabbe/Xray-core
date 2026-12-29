package chimera

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// splitConn adapts one HTTP/2 request/response exchange to a bidirectional stream.
type splitConn struct {
	writer io.WriteCloser
	reader io.ReadCloser
	cancel context.CancelFunc
	remote net.Addr
	local  net.Addr
	readMu sync.Mutex
	// Only the inbound stream has a ResponseWriter. Guard its lifetime:
	// net/http recycles it as soon as ServeHTTP returns.
	deadlineMu sync.Mutex
	controller *http.ResponseController
	once       sync.Once
	err        error
}

func (c *splitConn) Read(p []byte) (int, error) {
	// HTTP bodies, unlike net.Conn, need not support concurrent Reads.
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.reader.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

func (c *splitConn) Write(p []byte) (int, error) {
	return c.writer.Write(p)
}

func (c *splitConn) Close() error {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		if c.writer != nil {
			if err := c.writer.Close(); err != nil {
				c.err = err
			}
		}
		if c.reader != nil {
			if err := c.reader.Close(); err != nil && c.err == nil {
				c.err = err
			}
		}
		c.deadlineMu.Lock()
		c.controller = nil
		c.deadlineMu.Unlock()
	})
	return c.err
}

func (c *splitConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return &net.TCPAddr{}
}

func (c *splitConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return &net.TCPAddr{}
}

func (c *splitConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *splitConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.controller != nil {
		return c.controller.SetReadDeadline(t)
	}
	if r, ok := c.reader.(interface{ SetReadDeadline(time.Time) error }); ok {
		return r.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (c *splitConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.controller != nil {
		return c.controller.SetWriteDeadline(t)
	}
	if w, ok := c.writer.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return w.SetWriteDeadline(t)
	}
	return net.ErrClosed
}
