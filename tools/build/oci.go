// SPDX-License-Identifier: AGPL-3.0-only

package main

// Container-Abbild der Zentrale im OCI-Format, nur mit der Standardbibliothek
// (kein Docker, kein Buildah beim Bauen). Das Abbild hat eine einzige Schicht
// ohne Betriebssystem: das statische Programm, die Lizenz, /etc/passwd und
// /etc/group mit dem Konto openexclusa (65532) und leere Ordner für
// Einstellungen und Daten. Alle Zeiten sind die Commit-Zeit, die Reihenfolge
// ist fest, gzip ohne Zeitstempel: Das Abbild ist reproduzierbar.
//
// Ergebnis ist ein OCI-Image-Layout als tar-Datei
// openexclusa_<version>_<arch>.oci.tar. Laden mit
// "podman load -i <datei>" oder "docker load -i <datei>" (Docker ab 25).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const ociUID = 65532

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *ociPlatform      `json:"platform,omitempty"`
}

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

func ociDigest(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func ociName(ver, arch string) string { return "openexclusa_" + ver + "_" + arch + ".oci.tar" }

// ociLayer baut die Schicht (tar) und gibt sie unkomprimiert und mit gzip zurück.
func ociLayer(bin []byte, mtime time.Time) (raw, gz []byte, err error) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	dir := func(name string, uid int, mode int64) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: mode, Uid: uid, Gid: uid, ModTime: mtime, Format: tar.FormatPAX})
	}
	file := func(name string, data []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(data)), ModTime: mtime, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	passwd := fmt.Sprintf("root:x:0:0:root:/root:/sbin/nologin\nopenexclusa:x:%d:%d:OpenExclusa:/var/lib/openexclusa:/sbin/nologin\n", ociUID, ociUID)
	group := fmt.Sprintf("root:x:0:\nopenexclusa:x:%d:\n", ociUID)
	steps := []func() error{
		func() error { return dir("etc", 0, 0o755) },
		func() error { return file("etc/group", []byte(group), 0o644) },
		func() error { return dir("etc/openexclusa", 0, 0o755) },
		func() error { return file("etc/passwd", []byte(passwd), 0o644) },
		func() error { return dir("tmp", 0, 0o1777) },
		func() error { return dir("usr", 0, 0o755) },
		func() error { return dir("usr/bin", 0, 0o755) },
		func() error { return file("usr/bin/openexclusa", bin, 0o755) },
		func() error { return dir("usr/share", 0, 0o755) },
		func() error { return dir("usr/share/doc", 0, 0o755) },
		func() error { return dir("usr/share/doc/openexclusa", 0, 0o755) },
		func() error {
			return file("usr/share/doc/openexclusa/copyright", copyrightFile("openexclusa"), 0o644)
		},
		func() error { return dir("var", 0, 0o755) },
		func() error { return dir("var/lib", 0, 0o755) },
		func() error { return dir("var/lib/openexclusa", ociUID, 0o750) },
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return nil, nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	var gb bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gb, gzip.BestCompression)
	if err != nil {
		return nil, nil, err
	}
	if _, err := zw.Write(tb.Bytes()); err != nil {
		return nil, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	return tb.Bytes(), gb.Bytes(), nil
}

// buildOCI schreibt das Abbild für eine Architektur aus dem gebauten Programm.
func buildOCI(out, binName, arch, ver string, mtime time.Time) (string, error) {
	bin, err := os.ReadFile(filepath.Join(out, binName))
	if err != nil {
		return "", err
	}
	raw, gz, err := ociLayer(bin, mtime)
	if err != nil {
		return "", err
	}
	created := mtime.UTC().Format(time.RFC3339)
	labels := map[string]string{
		"org.opencontainers.image.title":    "OpenExclusa",
		"org.opencontainers.image.version":  ver,
		"org.opencontainers.image.vendor":   "Garrulus IT",
		"org.opencontainers.image.licenses": "AGPL-3.0-only",
		"org.opencontainers.image.created":  created,
	}
	config, err := json.Marshal(map[string]any{
		"architecture": arch,
		"os":           "linux",
		"created":      created,
		"config": map[string]any{
			"User":         fmt.Sprintf("%d:%d", ociUID, ociUID),
			"Entrypoint":   []string{"/usr/bin/openexclusa"},
			"Cmd":          []string{"container"},
			"WorkingDir":   "/var/lib/openexclusa",
			"Env":          []string{"OPENEXCLUSA_ADRESSE=0.0.0.0:8080", "OPENEXCLUSA_SCHLUESSEL=/etc/openexclusa/schluessel"},
			"ExposedPorts": map[string]any{"8080/tcp": map[string]any{}},
			"Labels":       labels,
		},
		"rootfs":  map[string]any{"type": "layers", "diff_ids": []string{ociDigest(raw)}},
		"history": []map[string]any{{"created": created, "created_by": "go run ./tools/build"}},
	})
	if err != nil {
		return "", err
	}
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        ociDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: ociDigest(config), Size: int64(len(config))},
		"layers":        []ociDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: ociDigest(gz), Size: int64(len(gz))}},
		"annotations":   map[string]string{"org.opencontainers.image.version": ver, "org.opencontainers.image.created": created},
	})
	if err != nil {
		return "", err
	}
	ref := "localhost/openexclusa:" + ver
	index, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []ociDescriptor{{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    ociDigest(manifest), Size: int64(len(manifest)),
			Platform: &ociPlatform{Architecture: arch, OS: "linux"},
			Annotations: map[string]string{
				"org.opencontainers.image.ref.name": ref,
				"io.containerd.image.name":          ref,
			},
		}},
	})
	if err != nil {
		return "", err
	}

	var ob bytes.Buffer
	tw := tar.NewWriter(&ob)
	put := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: mtime, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	blob := func(b []byte) string { return "blobs/sha256/" + ociDigest(b)[len("sha256:"):] }
	for _, e := range []struct {
		name string
		data []byte
	}{
		{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{"index.json", index},
		{blob(config), config},
		{blob(manifest), manifest},
		{blob(gz), gz},
	} {
		if err := put(e.name, e.data); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	name := ociName(ver, arch)
	if err := os.WriteFile(filepath.Join(out, name), ob.Bytes(), 0o644); err != nil {
		return "", err
	}
	fmt.Println("Abbild:", filepath.Join(out, name))
	return name, nil
}
