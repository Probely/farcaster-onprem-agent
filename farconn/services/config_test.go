package services

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
)

func TestFetchConfigSendsUserAgent(t *testing.T) {
	platform := fmt.Sprintf("(%s %s)", runtime.GOOS, runtime.GOARCH)
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{"image version", "3.0.79", "Probely Farcaster/3.0.79 " + platform},
		{"no version", "", "Probely Farcaster/dev " + platform},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("FARCASTER_VERSION", tt.version)
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("User-Agent")
				_, _ = w.Write([]byte("config"))
			}))
			defer srv.Close()

			data, err := FetchConfig("3yZe7d", srv.URL)
			if err != nil {
				t.Fatalf("FetchConfig: %v", err)
			}
			if string(data) != "config" {
				t.Errorf("data = %q, want %q", data, "config")
			}
			if got != tt.want {
				t.Errorf("User-Agent = %q, want %q", got, tt.want)
			}
		})
	}
}
