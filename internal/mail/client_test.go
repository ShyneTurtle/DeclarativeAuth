package mail

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// plainRelay is an SMTP server without STARTTLS. It returns its port, and the
// lines clients sent.
func plainRelay(t *testing.T) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan string, 200)
	go func() {
		defer close(lines)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reply := func(s string) { conn.Write([]byte(s + "\r\n")) }
		reply("220 relay")
		inData := false
		for sc := bufio.NewScanner(conn); sc.Scan(); {
			line := sc.Text()
			lines <- line
			switch {
			case inData && line == ".":
				inData = false
				reply("250 sent")
			case inData:
			case line == "DATA":
				inData = true
				reply("354 go on")
			case line == "QUIT":
				reply("221 bye")
				return
			default:
				reply("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, lines
}

func TestSend_RelayWithoutTLS(t *testing.T) {
	for _, allow := range []bool{false, true} {
		port, lines := plainRelay(t)
		c := &Client{Config: Config{
			Host: "127.0.0.1", Port: port, From: "Auth <auth@example.com>",
			Timeout: 5 * time.Second, AllowPlaintext: allow,
		}}
		err := c.Send("user@example.com", "Subject", "the-secret-link", "<p>the-secret-link</p>")
		var sent strings.Builder
		for l := range lines {
			sent.WriteString(l + "\n")
		}
		if allow {
			if err != nil {
				t.Errorf("allowed: %v", err)
			}
			if !strings.Contains(sent.String(), "MAIL FROM:<auth@example.com>") {
				t.Errorf("allowed, but not sent: %s", sent.String())
			}
			continue
		}
		if !errors.Is(err, ErrNoTLS) {
			t.Errorf("got %v, want ErrNoTLS", err)
		}
		if strings.Contains(sent.String(), "MAIL FROM") {
			t.Errorf("sent something in the clear: %s", sent.String())
		}
	}
}
