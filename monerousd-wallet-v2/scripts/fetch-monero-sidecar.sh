#!/usr/bin/env bash
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
#
# ⭐⭐ NATIVE HOLDINGS H2-bundle (lane livediag, 2026-11-28): the wallet ships the MONERO PROJECT'S OWN `monero-wallet-rpc` in its
# sidecar, so a person holds Monero under keys from their 24 words with nothing else installed (AGENTS.md §1 TRUE NORTH STAR).
#
# What it trusts, and how each is checked (fails closed at every step):
#   1. hashes.txt — the release's file list with SHA-256 sums, SIGNED by the Monero release key (binaryFate). The key is fetched
#      from the Monero repository and its FINGERPRINT must equal the one pinned below, or nothing is used.
#   2. the archive named in hashes.txt for this platform — its SHA-256 must equal the signed line.
#   3. only `monero-wallet-rpc` is copied out, to <sidecar dir>.
# Usage: fetch-monero-sidecar.sh <platform: mac-armv8|mac-x64|linux-x64|win-x64> <sidecar dir>
set -euo pipefail
PLATFORM="${1:?platform: mac-armv8 | mac-x64 | linux-x64 | win-x64}"
OUT="${2:?the sidecar directory}"
# binaryFate's release-signing key, as the Monero project publishes it (utils/gpg_keys/binaryfate.asc) — pinned by fingerprint
PINNED_FPR="81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# 0.3.9 CI red on Windows: Git bash's mkdir -m 700 cannot set POSIX modes on the runner's temp ("cannot change permissions of
# …/gnupg"); make the folder, then restrict it where the file system allows (gpg only warns on a looser home)
export GNUPGHOME="$WORK/gnupg"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME" 2>/dev/null || true

curl -fsSL --proto '=https' https://raw.githubusercontent.com/monero-project/monero/master/utils/gpg_keys/binaryfate.asc -o "$WORK/binaryfate.asc"
gpg --batch --import "$WORK/binaryfate.asc" 2>/dev/null
FPR="$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/ {print $10; exit}')"
if [ "$FPR" != "$PINNED_FPR" ]; then
  echo "⛔ the Monero release key's fingerprint is $FPR, not the pinned $PINNED_FPR — nothing was fetched" >&2
  exit 1
fi
curl -fsSL --proto '=https' https://www.getmonero.org/downloads/hashes.txt -o "$WORK/hashes.txt"
if ! gpg --batch --verify "$WORK/hashes.txt" 2>"$WORK/verify.log"; then
  echo "⛔ hashes.txt is not signed by the Monero release key:" >&2; cat "$WORK/verify.log" >&2; exit 1
fi
grep -q "Good signature" "$WORK/verify.log" || { echo "⛔ no good signature on hashes.txt" >&2; exit 1; }

# the CLI archive for this platform, named in the signed list
LINE="$(grep -E "^[0-9a-f]{64}[[:space:]]+monero-${PLATFORM}-v[0-9.]+\.(tar\.bz2|zip)$" "$WORK/hashes.txt" | head -1)"
[ -n "$LINE" ] || { echo "⛔ the signed list names no CLI archive for $PLATFORM" >&2; exit 1; }
SUM="${LINE%% *}"; FILE="$(echo "$LINE" | awk '{print $2}')"
curl -fsSL --proto '=https' "https://downloads.getmonero.org/cli/$FILE" -o "$WORK/$FILE"
GOT="$( (command -v sha256sum >/dev/null && sha256sum "$WORK/$FILE" || shasum -a 256 "$WORK/$FILE") | awk '{print $1}')"
if [ "$GOT" != "$SUM" ]; then
  echo "⛔ $FILE hashes to $GOT; the signed list says $SUM — nothing was used" >&2; exit 1
fi

mkdir -p "$WORK/x"
case "$FILE" in
  *.tar.bz2) tar -xjf "$WORK/$FILE" -C "$WORK/x" ;;
  # The windows-2025 runner image of 2026-12 ships no `unzip` (exit 127 on 0.3.10's first build). 7-Zip is on that image and
  # Python is everywhere the workflow runs; any one of the three extracts the same verified archive.
  *.zip)
    if command -v unzip >/dev/null; then unzip -q "$WORK/$FILE" -d "$WORK/x"
    # relative paths: Git-bash rewrites a bare /path argument for a Windows program, but not one glued to `-o`
    elif command -v 7z >/dev/null; then (cd "$WORK/x" && 7z x -y "../$FILE" >/dev/null)
    else "$(command -v python3 || command -v python)" -m zipfile -e "$WORK/$FILE" "$WORK/x"
    fi ;;
esac
BIN="monero-wallet-rpc"; [ "$PLATFORM" = "win-x64" ] && BIN="monero-wallet-rpc.exe"
SRC="$(find "$WORK/x" -type f -name "$BIN" | head -1)"
[ -n "$SRC" ] || { echo "⛔ $FILE holds no $BIN" >&2; exit 1; }
mkdir -p "$OUT"
cp "$SRC" "$OUT/$BIN"
chmod 755 "$OUT/$BIN"
echo "[monero-sidecar] $BIN from $FILE (signed SHA-256 $SUM) → $OUT/$BIN"
