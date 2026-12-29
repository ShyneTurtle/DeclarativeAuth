package mail

import (
	"io"
	"mime"
	"mime/multipart"
	netmail "net/mail"
	"strings"
	"testing"
)

func TestBuildMIME_AccentsSurviveSevenBitTransport(t *testing.T) {
	const subject, text = "Réinitialisation de votre mot de passe Café", "Définir : https://auth.example.com/reset/confirm?token=a-b_c&return_to=%2F\n"
	raw := buildMIME("Auth <a@example.com>", "b@example.com", subject, text, "<p>é</p>")
	if i := strings.IndexFunc(raw, func(r rune) bool { return r > 126 }); i >= 0 {
		t.Fatalf("non-ASCII byte at %d:\n%s", i, raw)
	}
	msg, err := netmail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); err != nil || got != subject {
		t.Errorf("subject = %q (%v), want %q", got, err, subject)
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	part, err := multipart.NewReader(msg.Body, params["boundary"]).NextPart() // decodes quoted-printable
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(part)
	if got := strings.ReplaceAll(string(body), "\r\n", "\n"); strings.TrimSpace(got) != strings.TrimSpace(text) {
		t.Errorf("text body = %q, want %q", got, text)
	}
}
