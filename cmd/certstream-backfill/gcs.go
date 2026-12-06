package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
)

// gcs reads objects from Google Cloud Storage through its JSON API.
//
// Credentials are Google's Application Default Credentials: a service
// account key named by GOOGLE_APPLICATION_CREDENTIALS, the account from
// "gcloud auth application-default login", or the VM's service account on
// Google Cloud. Only read access is requested. STORAGE_EMULATOR_HOST, if
// set, sends requests to that host without credentials instead (for
// testing against an emulator).
type gcs struct {
	client *http.Client
	base   string
}

func newGCS(ctx context.Context) (*gcs, error) {
	if host := os.Getenv("STORAGE_EMULATOR_HOST"); host != "" {
		if !strings.Contains(host, "://") {
			host = "http://" + host
		}

		return &gcs{client: http.DefaultClient, base: strings.TrimRight(host, "/")}, nil
	}

	client, err := google.DefaultClient(ctx, "https://www.googleapis.com/auth/devstorage.read_only")
	if err != nil {
		return nil, fmt.Errorf("Google credentials: %w (set GOOGLE_APPLICATION_CREDENTIALS to a service account key file, or run gcloud auth application-default login)", err)
	}

	return &gcs{client: client, base: "https://storage.googleapis.com"}, nil
}

// splitGS splits gs://bucket/rest into the bucket and the rest.
func splitGS(s string) (bucket, rest string, err error) {
	rest, ok := strings.CutPrefix(s, "gs://")
	if !ok {
		return "", "", fmt.Errorf("%q is not a gs:// URL", s)
	}

	bucket, rest, _ = strings.Cut(rest, "/")
	if bucket == "" {
		return "", "", fmt.Errorf("%q has no bucket", s)
	}

	return bucket, rest, nil
}

// list returns the objects named by a gs:// URL, sorted by name:
//   - gs://bucket/path/            every .parquet object under path/
//   - gs://bucket/path/part-*.parquet  objects matching the pattern (* ? [..]
//     in the last element only)
//   - gs://bucket/path/file.parquet that object
func (g *gcs) list(ctx context.Context, src string) ([]source, error) {
	bucket, rest, err := splitGS(src)
	if err != nil {
		return nil, err
	}

	prefix, pattern := rest, ""
	if dir, last := path.Split(rest); strings.ContainsAny(last, "*?[") {
		prefix, pattern = dir, last
	}

	var out []source

	token := ""

	for {
		q := url.Values{"prefix": {prefix}, "fields": {"items(name,size),nextPageToken"}}
		if token != "" {
			q.Set("pageToken", token)
		}

		var page struct {
			Items []struct {
				Name string `json:"name"`
				Size string `json:"size"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}

		if err := g.getJSON(ctx, g.base+"/storage/v1/b/"+url.PathEscape(bucket)+"/o?"+q.Encode(), &page); err != nil {
			return nil, fmt.Errorf("listing %s: %w", src, err)
		}

		for _, it := range page.Items {
			dir, last := path.Split(it.Name)

			switch {
			case strings.HasSuffix(it.Name, "/"):
				continue // folder placeholder
			case pattern != "":
				if ok, _ := path.Match(pattern, last); !ok || dir != prefix {
					continue
				}
			case it.Name != rest && !strings.HasSuffix(it.Name, ".parquet"):
				continue
			}

			var size int64

			fmt.Sscan(it.Size, &size)
			out = append(out, source{name: "gs://" + bucket + "/" + it.Name, bucket: bucket, object: it.Name, size: size})
		}

		if page.NextPageToken == "" {
			break
		}

		token = page.NextPageToken
	}

	return out, nil
}

// download copies an object into w, retrying a few times.
func (g *gcs) download(ctx context.Context, s source, w io.WriteSeeker) error {
	u := g.base + "/storage/v1/b/" + url.PathEscape(s.bucket) + "/o/" + url.PathEscape(s.object) + "?alt=media"

	var err error

	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt*attempt) * 5 * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			}

			if _, err := w.Seek(0, io.SeekStart); err != nil {
				return err
			}
		}

		if err = g.copyTo(ctx, u, w); err == nil || ctx.Err() != nil {
			return err
		}
	}

	return err
}

func (g *gcs) copyTo(ctx context.Context, u string, w io.Writer) error {
	resp, err := g.get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	_, err = io.Copy(w, resp.Body)

	return err
}

func (g *gcs) getJSON(ctx context.Context, u string, v any) error {
	resp, err := g.get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return json.NewDecoder(resp.Body).Decode(v)
}

func (g *gcs) get(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()

		return nil, errors.New(resp.Status + ": " + strings.TrimSpace(string(msg)))
	}

	return resp, nil
}
