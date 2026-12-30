package ldapserver

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Limits on what a client can make this server read. Anyone who can reach the
// port gets this far without logging in, so they are generous for a Bind or a
// Search (a few hundred bytes) and nothing more.
const (
	maxMessageBytes = 64 << 10
	maxBERDepth     = 32
	maxBERElements  = 4096
)

var (
	errMessageTooLarge = fmt.Errorf("message larger than %d bytes", maxMessageBytes)
	errMalformedBER    = errors.New("malformed BER")
	errBERTooComplex   = errors.New("BER nested too deeply or made of too many elements")
)

// readMessage reads one LDAPMessage. It checks the announced length before
// allocating anything for it, and the structure before handing the bytes to
// the BER library, which decodes nested elements recursively with no limit.
//
// started is called once the first byte has arrived. Reading never goes past
// the end of the message: after StartTLS, the next byte belongs to the TLS
// handshake.
func readMessage(r io.Reader, started func()) (*ber.Packet, error) {
	header := make([]byte, 2, 6)
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return nil, err
	}
	started()
	if header[0] != 0x30 { // every LDAPMessage is a SEQUENCE
		return nil, errMalformedBER
	}
	if _, err := io.ReadFull(r, header[1:2]); err != nil {
		return nil, noEOF(err)
	}
	if header[1] > 0x80 {
		extra := int(header[1] & 0x7f)
		if extra > 4 {
			return nil, errMessageTooLarge
		}
		header = header[:2+extra]
		if _, err := io.ReadFull(r, header[2:]); err != nil {
			return nil, noEOF(err)
		}
	}
	length, _, err := berLength(header[1:])
	if err != nil {
		return nil, err
	}
	if length > maxMessageBytes {
		return nil, errMessageTooLarge
	}
	message := make([]byte, len(header)+length)
	copy(message, header)
	if _, err := io.ReadFull(r, message[len(header):]); err != nil {
		return nil, noEOF(err)
	}
	return decodeBER(message)
}

// noEOF marks a connection closed in the middle of a message as an error,
// unlike one closed between two.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// decodeBER is ber.DecodePacketErr for bytes that come from a client.
func decodeBER(data []byte) (*ber.Packet, error) {
	elements := 0
	rest, err := checkElement(data, 0, &elements)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errMalformedBER
	}
	return ber.DecodePacketErr(data)
}

// checkElement checks the element at the start of data and everything in it,
// and returns what follows.
func checkElement(data []byte, depth int, elements *int) (rest []byte, err error) {
	*elements++
	if depth > maxBERDepth || *elements > maxBERElements {
		return nil, errBERTooComplex
	}
	// LDAP has no tag above 30, the ones that need more than a byte.
	if len(data) < 2 || data[0]&0x1f == 0x1f {
		return nil, errMalformedBER
	}
	length, size, err := berLength(data[1:])
	if err != nil {
		return nil, err
	}
	content := data[1+size:]
	if length > len(content) {
		return nil, errMalformedBER
	}
	content, rest = content[:length], content[length:]
	if data[0]&0x20 != 0 { // constructed: made of other elements
		for len(content) > 0 {
			if content, err = checkElement(content, depth+1, elements); err != nil {
				return nil, err
			}
		}
	}
	return rest, nil
}

// berLength decodes the length at the start of data, and returns how many
// bytes it takes. The "indefinite" form isn't allowed in LDAP (RFC 4511 §5.1).
func berLength(data []byte) (length, size int, err error) {
	if len(data) == 0 {
		return 0, 0, errMalformedBER
	}
	if data[0] < 0x80 {
		return int(data[0]), 1, nil
	}
	size = 1 + int(data[0]&0x7f)
	if size == 1 || size > 5 || len(data) < size {
		return 0, 0, errMalformedBER
	}
	var n int64
	for _, b := range data[1:size] {
		n = n<<8 | int64(b)
	}
	if n > maxMessageBytes {
		return 0, 0, errMessageTooLarge
	}
	return int(n), size, nil
}

// timedWriter gives every write its own deadline, so that a client which
// stops reading can't hold on to a connection and its pending results.
type timedWriter struct{ net.Conn }

func (w timedWriter) Write(p []byte) (int, error) {
	if err := w.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return 0, err
	}
	return w.Conn.Write(p)
}
