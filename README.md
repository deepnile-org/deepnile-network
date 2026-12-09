# DeepNile: the network

DeepNile runs large AI models on ordinary home computers. A model is cut into blocks of layers, each block runs on a
different member's computer, and the computers hand the work along a chain. This repository is the code that makes
that possible: the link between devices, the block layer that runs a model's part, the directory that finds members,
the checks that catch a member who cheats, the downloader and the release tools.

It is work in progress, published as we build it. Nothing here is released yet.

## What is where

| Folder | What it is |
|---|---|
| `tools/mt-link` | **mt-node**, one device's single door to every partner: a long-lived UDP port, NAT traversal, encrypted sessions (Noise IK on Monocypher), relays when no direct path exists, the members' swarm. `test/` holds its emulation list: whole networks of nodes on one computer, with routers and losses simulated. |
| `tools/mt-block` | **mt-block**, the block layer: a member serves its layers of a GGUF model, the head chains the members and checks their answers. Built on llama.cpp. `suite/` runs it on real models. |
| `tools/mt-dir` | the directory: a member's signed card (**mt-card**), the swarm's view, how members meet and spread. |
| `tools/crypto` | Ed25519 and SHA-512 (`dn-sign.h`) on Monocypher, SHA-256 (`dn-sha256.h`) and the system's random source (`dn-random.h`), one copy of each for every program. |
| `tools/integrity` | the hidden exams' generator and the measurements behind the integrity checks. |
| `tools/obs` | latency observability: push-sum averaging with masks (`mt-agg.h`) and its simulator. |
| `tools/run` | the runner that keeps a device's servers alive and stops them on request. |
| `tools/fetch` | the downloader: manifests, resumable chunked downloads with every chunk verified, a member's share of a model by byte ranges. |
| `tools/release` | the release tools: TUF metadata, the reproducible build checks, the key ceremony kit, and our llama.cpp changes as patches (`tools/release/llama`). |
| `tools/chain-sim` | simulators of placement, chains and the swarm, in plain Python. |

Why each part works the way it does is written in its specification, in
[deepnile-specs](https://github.com/deepnile-org/deepnile-specs). The comments in the code point to the spec's
sections, and to the numbered decisions and rounds of our lab notes, which are not public yet.

## Building on Windows

You need Visual Studio 2022 with the C++ workload. Each build makes a binary with a name of its own, so a new build
never overwrites one that a test is using:

```
powershell -File tools\mt-link\build-msvc.ps1 -Name dev
tools\mt-link\out\mt-node-dev.exe --selftest

powershell -File tools\mt-dir\build.ps1 -Name mt-card-dev
tools\mt-dir\out\mt-card-dev.exe selftest

powershell -File tools\obs\build-agg-sim.ps1 -Name agg-sim-dev
tools\obs\out\agg-sim-dev.exe --selftest
```

`-Repro` gives the reproducible build (no time stamps, no folder names in the binary): two copies of one commit in two
folders give the same bytes (`tools\release\repro-check.ps1`).

mt-block builds against llama.cpp at commit 8bed7cf with our patch applied (`tools\release\llama`, each patch with its
SHA-256). `tools\release\build-block.ps1` takes a clone of llama.cpp at that commit (`-Upstream`), applies the
patch and builds; its first lines say what else it needs (CUDA's and LLVM's parts for the GPU builds).

## Tests

- `mt-node --selftest`, `mt-card selftest` and `agg-sim --selftest` check every failure case their specs list, in a
  second or two, with no network.
- `python tools\mt-link\test\run_list.py <mt-node.exe> <out folder>` runs the link's whole emulation list, one test
  after another: hours, not minutes.
- The Python tools' tests need nothing but Python 3.11: `python tools\fetch\test_fetch.py` (against a local HTTP
  server), `python tools\run\test_run.py`, and `python tools\mt-dir\test_card.py --exe <mt-card.exe>` for the card
  tool end to end. Each file's first lines say what it covers and what it needs.

Each test prints one line saying what it checked and what it saw.

## Licence

Apache License 2.0, copyright MT THEMES LTD: see `LICENSE`. Third-party code and its licences are listed in
`NOTICE.md`. The name DeepNile and its mark are not licensed. To contribute, see `CONTRIBUTING.md`; to report a
security problem, `SECURITY.md`.

More: [deepnile.org](https://deepnile.org) (the open project) · [deepnile.net](https://deepnile.net) (the network) ·
[deepnile.com](https://deepnile.com) (the program)
