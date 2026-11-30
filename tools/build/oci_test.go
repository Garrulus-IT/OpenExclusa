// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func lesenTar(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	out := map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h
	}
}

func blobAus(t *testing.T, b []byte, digest string) []byte {
	t.Helper()
	want := "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:")
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("%s fehlt: %v", want, err)
		}
		if h.Name == want {
			d, _ := io.ReadAll(tr)
			if ociDigest(d) != digest {
				t.Fatalf("%s: Prüfsumme stimmt nicht", want)
			}
			return d
		}
	}
}

// TestOCI: gültiges Layout, Prüfsummen stimmen, Programm als Nicht-root,
// zweimal gebaut ist bitgleich.
func TestOCI(t *testing.T) {
	out := t.TempDir()
	os.WriteFile(filepath.Join(out, "openexclusa"), []byte("#!programm"), 0o755)
	mtime := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	name, err := buildOCI(out, "openexclusa", "amd64", "0.9.0", mtime)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(filepath.Join(out, name))
	if _, err := buildOCI(out, "openexclusa", "amd64", "0.9.0", mtime); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, name))
	if !bytes.Equal(a, b) {
		t.Fatal("Abbild nicht reproduzierbar")
	}
	if name != "openexclusa_0.9.0_amd64.oci.tar" {
		t.Fatalf("Name %q", name)
	}
	hs := lesenTar(t, a)
	if hs["oci-layout"] == nil || hs["index.json"] == nil {
		t.Fatal("oci-layout oder index.json fehlt")
	}
	var index struct {
		Manifests []ociDescriptor `json:"manifests"`
	}
	tr := tar.NewReader(bytes.NewReader(a))
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		if h.Name == "index.json" {
			json.NewDecoder(tr).Decode(&index)
		}
	}
	if len(index.Manifests) != 1 || index.Manifests[0].Annotations["org.opencontainers.image.ref.name"] != "localhost/openexclusa:0.9.0" {
		t.Fatalf("index: %+v", index)
	}
	var man struct {
		Config ociDescriptor   `json:"config"`
		Layers []ociDescriptor `json:"layers"`
	}
	json.Unmarshal(blobAus(t, a, index.Manifests[0].Digest), &man)
	var cfg struct {
		Config struct {
			User       string
			Entrypoint []string
		} `json:"config"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	json.Unmarshal(blobAus(t, a, man.Config.Digest), &cfg)
	if cfg.Config.User != "65532:65532" || cfg.Config.Entrypoint[0] != "/usr/bin/openexclusa" {
		t.Fatalf("config: %+v", cfg)
	}
	gz := blobAus(t, a, man.Layers[0].Digest)
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if len(cfg.RootFS.DiffIDs) != 1 || cfg.RootFS.DiffIDs[0] != ociDigest(raw) {
		t.Fatal("diff_id stimmt nicht")
	}
	layer := lesenTar(t, raw)
	if h := layer["usr/bin/openexclusa"]; h == nil || h.Mode != 0o755 || h.Uid != 0 {
		t.Fatalf("Programm: %+v", h)
	}
	if h := layer["var/lib/openexclusa/"]; h == nil || h.Uid != ociUID {
		t.Fatalf("Datenordner: %+v", h)
	}
	if layer["etc/passwd"] == nil || layer["usr/share/doc/openexclusa/copyright"] == nil {
		t.Fatal("passwd oder Lizenz fehlt")
	}
}
