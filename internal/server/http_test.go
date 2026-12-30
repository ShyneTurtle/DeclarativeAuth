package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLimitBody(t *testing.T) {
	h := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	for _, tc := range []struct {
		path string
		size int
		want int
	}{
		{"/login", maxRequestBody, http.StatusOK},
		{"/login", maxRequestBody + 1, http.StatusRequestEntityTooLarge},
		{"/admin/config/save/users.yaml", maxRequestBody + 1, http.StatusOK},
		{"/admin/config/save/users.yaml", maxConfigFileBody + 1, http.StatusRequestEntityTooLarge},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(strings.Repeat("a", tc.size))))
		if rec.Code != tc.want {
			t.Errorf("%d bytes to %s: %d, want %d", tc.size, tc.path, rec.Code, tc.want)
		}
	}
}
