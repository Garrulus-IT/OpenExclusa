// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func cmdInstall(context.Context, []string, io.Writer) error {
	return errors.New("installieren gibt es nur unter Linux (Debian, Ubuntu); sonst das Container-Abbild, siehe docs/betrieb.md")
}

func cmdInternPostgres(context.Context, []string, io.Writer) error {
	return errors.New("nur unter Linux")
}
