#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
python3 assess.py cases/hash_mismatch/profile.json cases/hash_mismatch/evidence --now 2026-03-10T00:00:00Z --out "${TMPDIR:-/tmp}/rr-out"
