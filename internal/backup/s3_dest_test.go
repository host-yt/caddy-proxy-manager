package backup

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func TestS3BucketLocationResponseLimit(t *testing.T) {
	const location = "<LocationConstraint>eu-central-1</LocationConstraint>"
	for _, tc := range []struct {
		name, body, encoding, wantErr string
	}{
		{name: "normal", body: location},
		{name: "at limit", body: location + strings.Repeat(" ", maxS3LocationResponseBytes-len(location))},
		{
			name:    "over limit after valid XML",
			body:    location + strings.Repeat(" ", maxS3LocationResponseBytes-len(location)+1),
			wantErr: "bucket location response too large",
		},
		{name: "unsupported encoding", encoding: "br", wantErr: "unsupported bucket location response encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || !r.URL.Query().Has("location") {
					t.Error("expected a bucket location request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				// Flush headers first so the client cannot rely on Content-Length.
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
				Creds:        credentials.NewStaticV4("test-key", "test-secret", ""),
				Transport:    s3LocationTransport{server.Client().Transport},
				BucketLookup: minio.BucketLookupPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.GetBucketLocation(t.Context(), "test-bucket")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("wanted error containing %q, got %v", tc.wantErr, err)
				}
			} else if err != nil || got != "eu-central-1" {
				t.Fatalf("got location %q, error %v", got, err)
			}
		})
	}
}
