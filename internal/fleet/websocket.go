package fleet

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	continuation = 0
	textFrame    = 1
	closeFrame   = 8
	ping         = 9
	pong         = 10
)

type session struct {
	*Tunnel
	mu     sync.Mutex
	closed bool
}

// RFC 6455 sections 5.2–5.5. Mask every client frame with a fresh key.
// Serialize deadline changes with the corresponding complete frame.
func (s *session) write(op byte, data []byte) error {
	if len(data) > maxMessage || (op >= 8 && len(data) > 125) {
		return ErrFrame
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSession
	}
	if op == closeFrame {
		s.closed = true
	}
	buf := make([]byte, 0, len(data)+14)
	buf = append(buf, 0x80|op)
	switch n := len(data); {
	case n < 126:
		buf = append(buf, 0x80|byte(n))
	case n <= 65535:
		buf = binary.BigEndian.AppendUint16(append(buf, 0xfe), uint16(n))
	default:
		buf = binary.BigEndian.AppendUint64(append(buf, 0xff), uint64(n))
	}
	var key [4]byte
	rand.Read(key[:])
	buf = append(buf, key[:]...)
	for i, b := range data {
		buf = append(buf, b^key[i%4])
	}
	if s.conn.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
		return ErrSession
	}
	if _, err := s.conn.Write(buf); err != nil {
		s.closed = true
		return ErrSession
	}
	return nil
}

// Server frames must be unmasked. Reject nonminimal encodings and bound
// allocation before converting a peer-supplied length to int.
func readHeader(r io.Reader) (byte, bool, int, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:2]); err != nil {
		return 0, false, 0, ErrSession
	}
	op, fin, n := h[0]&15, h[0]&128 != 0, uint64(h[1])
	if h[0]&0x70 != 0 || n >= 128 || (op >= 8 && (!fin || n > 125)) {
		return 0, false, 0, ErrFrame
	}
	switch n {
	case 126:
		if _, err := io.ReadFull(r, h[:2]); err != nil {
			return 0, false, 0, ErrSession
		}
		n = uint64(binary.BigEndian.Uint16(h[:2]))
		if n < 126 {
			return 0, false, 0, ErrFrame
		}
	case 127:
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return 0, false, 0, ErrSession
		}
		n = binary.BigEndian.Uint64(h[:])
		if n <= 65535 || n > maxMessage {
			return 0, false, 0, ErrFrame
		}
	}
	return op, fin, int(n), nil
}

func validClose(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if len(b) < 2 || !utf8.Valid(b[2:]) {
		return false
	}
	code := binary.BigEndian.Uint16(b)
	return code >= 3000 && code <= 4999 || code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006
}

func (s *session) readMessage() ([]byte, error) {
	var data []byte
	fragmented := false
	for {
		op, fin, n, err := readHeader(s.reader)
		if err != nil {
			return nil, err
		}
		switch op {
		case ping, pong, closeFrame:
			var control [125]byte
			payload := control[:n]
			if _, err := io.ReadFull(s.reader, payload); err != nil {
				return nil, ErrSession
			}
			switch op {
			case ping:
				if err := s.write(pong, payload); err != nil {
					return nil, err
				}
			case pong:
				if s.conn.SetReadDeadline(time.Now().Add(readTimeout)) != nil {
					return nil, ErrSession
				}
			case closeFrame:
				if !validClose(payload) {
					return nil, ErrFrame
				}
				if err := s.write(closeFrame, payload); err != nil {
					return nil, err
				}
				return nil, io.EOF
			}
		case textFrame, continuation:
			if (op == continuation) != fragmented || n > maxMessage-len(data) {
				return nil, ErrFrame
			}
			start := len(data)
			data = append(data, make([]byte, n)...)
			if _, err := io.ReadFull(s.reader, data[start:]); err != nil {
				return nil, ErrSession
			}
			if fin {
				if s.conn.SetReadDeadline(time.Now().Add(readTimeout)) != nil {
					return nil, ErrSession
				}
				return data, nil
			}
			fragmented = true
		default:
			return nil, ErrFrame
		}
	}
}
