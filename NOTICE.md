# DeepNile: the network

Copyright 2026 MT THEMES LTD. Licensed under the Apache License 2.0 (`LICENSE`). The name DeepNile and its mark are
not licensed.

## Third-party work in this repository

Each is kept as it came, with its own licence beside it.

| What | Where | Licence |
|---|---|---|
| Monocypher 4.0.3 (cryptography) | `tools/crypto/monocypher` | dual: BSD 2-Clause or CC0 1.0; the text is in its `LICENCE.md` |
| LZ4 1.10.0 (compression), by Yann Collet | `tools/mt-link/lz4.c`, `tools/mt-link/lz4.h` | BSD 2-Clause, in the files' own headers |
| Zstandard 1.5.6 (compression), by Meta Platforms, Inc. and affiliates | `tools/mt-link/zstd` | BSD 3-Clause (`LICENSE`) or GPLv2 (`COPYING`), at the user's choice; we use it under BSD |
| blst 0.3.17 (BLS signatures), by Supranational LLC | `tools/mt-block/blst` | Apache License 2.0 (`LICENSE`); where it came from and every file's SHA-256 are in `SOURCE.txt` |
| Our changes to llama.cpp, as patches on its commit 8bed7cf | `tools/release/llama` | the patches change llama.cpp's own files, so they keep llama.cpp's MIT licence (Copyright (c) 2023-2026 The ggml authors) |

## Used when building or testing, not kept here

| What | How | Licence |
|---|---|---|
| llama.cpp, commit 8bed7cf | a clone at that commit, which `tools/release/build-block.ps1` reads (`-Upstream`) and patches | MIT |
| python-tuf 7.0.1 and securesystemslib 1.6.0 | installed into `tools/release/.venv` for the release tools | Apache License 2.0 or MIT |
| Microsoft's C and C++ compiler and the Windows SDK | Visual Studio 2022 | Microsoft's licences |
