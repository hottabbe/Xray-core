package chimera

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// chimeraUploadReader coalesces bulk writes after the first large write so the
// HTTP/2 DATA layer sees fewer small TLS records. Startup and interactive
// writes pass through unchanged. This mirrors the measured Hray upload pipe.
type chimeraUploadReader struct {
	net.Conn
	bulk bool
}

func newUploadPipe() (io.ReadCloser, io.WriteCloser) {
	reader, writer := net.Pipe()
	return &chimeraUploadReader{Conn: reader}, writer
}

func (r *chimeraUploadReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.SetReadDeadline(time.Time{}); err != nil {
		// net.Pipe rejects deadline changes once either end closes.
		return r.Conn.Read(p)
	}
	n, err := r.Conn.Read(p)
	// A full read may leave a short tail of the same write in net.Pipe.
	r.bulk = r.bulk || n >= 4096
	if err != nil || n == len(p) {
		return n, err
	}
	// Pass startup and interactive writes through until the first large write.
	// Keep batching thereafter: a read may start with the tail of a prior write.
	if !r.bulk {
		return n, nil
	}
	// Wait for more bytes only after the first write, and bound the whole batch.
	if err := r.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		return n, nil
	}
	m, err := io.ReadFull(r.Conn, p[n:])
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return n + m, err
}
