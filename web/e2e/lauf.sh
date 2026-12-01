#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Browser-Rundgang gegen eine laufende Instanz (Umgebung siehe rundgang.mjs).
set -eu
cd "$(dirname "$0")/.."
exec node e2e/rundgang.mjs
