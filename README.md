# cmdrvl

> *One CLI front door for deterministic, agent-native data workflows.*

Install the wrapper and its local workflow tools from the CMD+RVL Homebrew tap.

```bash
brew install cmdrvl/tap/cmdrvl
```

Prebuilt binaries and signed checksums are available on the [GitHub Releases page](https://github.com/cmdrvl/cmdrvl/releases). To build from a checkout, run `cargo install --locked --path .`.

If you already have a different `cmdrvl` earlier on PATH, run the Homebrew binary directly with `"$(brew --prefix)/bin/cmdrvl" --version`.

```bash
cmdrvl orient --json
cmdrvl inspect data.xlsx --sheet Holdings --json
cmdrvl diff old.parquet new.parquet --key loan_id,property_id --json
cmdrvl check data.parquet --rules rules.yaml --coverage coverage.yaml --json
cmdrvl ground --claims claims.jsonl --bind filing=filing.htm --lock source.lock.json --json
cmdrvl chart render margins.yaml --data margins.csv --svg out.svg --png out.png --json
```

For CSV, TSV, JSONL, Parquet, and Excel, `diff` runs `shape` first and stops if the inputs are incompatible. Compatible inputs go to `rvl`. Plain text, Markdown, HTML, and XML go to `redline`. Pass a comma-separated composite key or repeat `--key` on `inspect` and `diff`. For `ground`, provide `--lock` to check an existing pin. With no lock supplied, the command pins the sources for that run.

`orient` looks for spine binaries and extensions on PATH, checks locally visible activity, and gives typed next actions for missing tools. With `--view full`, it probes tool versions and health, hashes executables and workspace policy files, and lists extension paths. Add `--probe-plugins` to let full orientation invoke extensions with `--describe`. An unobserved boundary is reported as unknown.

Workflow JSON now uses the shared `control.v0` envelope. Read `verdict`, `coverage`, and `answer` for the outcome and summary. Exit 0 indicates a positive result, 1 indicates a domain result such as a change or incompatible inputs, and 2 indicates a refusal or usage error. The wrapper disables witness recording for these workflows. Output is redacted by default. For supported commands, `--explicit --view full` requests the leaf report after Veil authorizes all input paths.

Use `--view full` for more detail or `--view frontier --cursor N` for a page of answer-changing unknowns. Save a local checkpoint with `--checkpoint`, then use the `refs.handoff` value with `cmdrvl handoff load REF --json` or re-run the same workflow with `--view delta --since REF`. Handoffs store file paths and content hashes locally under `~/.cmdrvl/state/cmdrvl/handoffs`. Set `CMDRVL_STATE_DIR` to choose another location. A handoff load refuses when an input has drifted. Workflows can export a metadata-only, local-artifact `inquiry.v0` with `--emit-inquiry PATH`.

Use `cmdrvl capabilities --json` or `cmdrvl --describe` for the operator contract, `cmdrvl --schema` for the doctor schema, `cmdrvl --control-schema` for workflow and handoff reports, and `cmdrvl robot-docs guide` for agent instructions.

External commands installed as `cmdrvl-<name>` on PATH receive the arguments after `cmdrvl <name>`. Built-in names take precedence. Extensions control their own output, side effects, and exit status.

> **Looking for zero-install browser demos or Claude Artifacts?** Try all 17 open-source CLI tools offline in your browser at **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)** — with live compiled `@cmdrvl/web` Rust WASM running on `redline`, `verify`, `hash`, `pack`, and `lock` — or use **[`@cmdrvl/web`](https://github.com/cmdrvl/web)** to embed the shared Rust verification engines directly in a browser tab or Claude Artifact with zero server and zero file uploads. Use `cmdrvl` and the CLI suite below for local terminal workflows, AI coding agents, CI pipelines, and large datasets.

For the full end-to-end architectural blueprint — the **L0–L10 Epistemic Tower**, **Boundary Plane (`veil` + `airlock`)**, **Counterfactual Twin Plane (`twinning`)**, **Fractal `control.v0` Grammar**, **4 Accretion Ratchets**, and **Multi-Agent Handoff** — see **[docs/SYSTEM_ARCHITECTURE.md](./docs/SYSTEM_ARCHITECTURE.md)**.

---

## Why `cmdrvl` exists

The CMD+RVL spine ships focused, deterministic Rust tools — [`shape`](https://cmdrvl.com/tools/shape/), [`rvl`](https://cmdrvl.com/tools/rvl/), [`redline`](https://cmdrvl.com/tools/redline/), [`profile`](https://cmdrvl.com/tools/profile/), [`verify`](https://cmdrvl.com/tools/verify/), [`coverage`](https://cmdrvl.com/tools/coverage/), [`benchmark`](https://cmdrvl.com/tools/benchmark/), [`assess`](https://cmdrvl.com/tools/assess/), [`fingerprint`](https://cmdrvl.com/tools/fingerprint/), [`vacuum`](https://cmdrvl.com/tools/vacuum/), [`hashbytes`](https://cmdrvl.com/tools/hash/), [`lock`](https://cmdrvl.com/tools/lock/), [`pack`](https://cmdrvl.com/tools/pack/), [`canon`](https://cmdrvl.com/tools/canon/), `chart`, `portal` (`portal-compiler`, `portal-gate`, `covenant`), [`decoding`](https://cmdrvl.com/tools/decoding/), [`twinning`](https://cmdrvl.com/tools/twinning/), [`veil`](https://cmdrvl.com/tools/veil/), and [`airlock`](https://cmdrvl.com/tools/airlock/) — so AI coding agents get **verifiable facts instead of guesses** about data.

Chaining standalone binaries works for custom pipelines, but an agent in the driver's seat needs **one cold-start orientation call, one token-bounded control grammar (`brief` / `delta` / `frontier`), typed `next_actions[]`, and zero-ceremony composition** across local checks, synthetic twins, and sealed receipts without leaking raw sensitive data into model context.

`cmdrvl` is that front door.

---

## Planned surface

```bash
# Ephemeral synthetic twin and sealed workstation
cmdrvl twin up --schema schema.sql --port 0 --json
cmdrvl sandbox --twin --egress airlock -- claude

# Sealed receipts, boundary-gated publishing, and offline verification
cmdrvl receipt old.csv new.csv --key loan_id --out ./receipt/
cmdrvl publish --pack ./receipt/ --policy portal.yaml --covenant covenant.yaml --out ./published/
cmdrvl verify ./published/ --json
```

---

## Architecture direction

- **One coherent abstraction tower ([docs/SYSTEM_ARCHITECTURE.md](./docs/SYSTEM_ARCHITECTURE.md)):** Every command projects into the same compact, token-bounded `control.v0`-compatible envelope (`verdict`, `boundary`, `coverage`, `unknowns[]`, `budget`, `refs{}`, typed `next_actions[]` with `effect_class`) so agents spend context only on answer-changing frontiers and turn-over-turn deltas.
- **Pure, deterministic spine leaves & shared libraries:** `shape`, `rvl`, `redline`, `profile`, `verify`, `coverage`, `benchmark`, `assess`, `fingerprint`, `vacuum`, `hashbytes`, `lock`, `pack`, `canon`, `chart`, `portal`, `decoding`, and `veil` hook mode remain fast, synchronous, `#![forbid(unsafe_code)]` Rust crates governed by [`spine-rules`](https://github.com/cmdrvl/spine-rules) and [`evidence-protocol`](https://github.com/cmdrvl/evidence-protocol), sharing [`tabular`](https://github.com/cmdrvl/tabular) for deterministic CSV/TSV/JSONL/Parquet/XLSX parsing.
- **Extensible porcelain with atomic sealing:** `cmdrvl` owns the canonical binary name with git-style `cmdrvl-<subcommand>` plugin dispatch on `$PATH` (never shadowing built-ins), atomic two-phase `pack seal` + `pack verify` receipts, and zero unnecessary async runtime overhead on local CLI/twin shells.
- **Monotone zero-retention boundaries by default:** Pairs [`veil`](https://github.com/cmdrvl/veil) (ingress OS sandbox + broker + flag policy) and [`airlock`](https://github.com/cmdrvl/airlock) (egress wire gate + signed manifests + protected-corpus Bloom filters) over shared [`boundary-detectors`](https://github.com/cmdrvl/boundary-detectors) so agents inspect, diff, verify, and seal sensitive datasets without pulling raw bytes into model context.

---

## Use the spine tools today

The individual open-source tools are available via Homebrew:

```bash
brew install cmdrvl/tap/{vacuum,cmdrvl-hash,fingerprint,profile,lock,shape,rvl,redline,verify,coverage,decoding,cmdrvl-benchmark,assess,canon,chart,portal,pack,twinning,veil,airlock}
```

See **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)** to try all 17 interactive offline CLI demos in your browser, [github.com/cmdrvl](https://github.com/cmdrvl) for the full repository catalog, and the [Agent Operator Guide (`AGENT_PROMPT.md`)](https://github.com/cmdrvl/.github/blob/main/profile/AGENT_PROMPT.md) or [System Prompt (`SYSTEM_PROMPT.md`)](https://github.com/cmdrvl/.github/blob/main/profile/SYSTEM_PROMPT.md) for AI coding agent usage.

**Interactive browser walkthroughs & simulators:**
- **Diff & comparability:** [`rvl`](https://cmdrvl.com/tools/rvl/) · [`redline`](https://cmdrvl.com/tools/redline/) *(live WASM)* · [`shape`](https://cmdrvl.com/tools/shape/) · [`profile`](https://cmdrvl.com/tools/profile/)
- **Verification, sufficiency & sealing:** [`verify`](https://cmdrvl.com/tools/verify/) *(live WASM)* · [`coverage`](https://cmdrvl.com/tools/coverage/) · [`pack`](https://cmdrvl.com/tools/pack/) *(live WASM)* · [`lock`](https://cmdrvl.com/tools/lock/) *(live WASM)* · [`hashbytes`](https://cmdrvl.com/tools/hash/) *(live WASM)*
- **Classification, convergence & grading:** [`fingerprint`](https://cmdrvl.com/tools/fingerprint/) · [`canon`](https://cmdrvl.com/tools/canon/) · [`decoding`](https://cmdrvl.com/tools/decoding/) · [`benchmark`](https://cmdrvl.com/tools/benchmark/) · [`assess`](https://cmdrvl.com/tools/assess/)
- **Local OS boundaries & twins (CLI-only, browser simulators/guides):** [`vacuum`](https://cmdrvl.com/tools/vacuum/) · [`veil`](https://cmdrvl.com/tools/veil/) · [`airlock`](https://cmdrvl.com/tools/airlock/) · [`twinning`](https://cmdrvl.com/tools/twinning/)

**Live production showcase ([Private Credit Watch](https://privatecredit.watch)):** See the CMD+RVL spine running end-to-end on public SEC filings across [171 BDCs ($545.88B Q3 2026 fair value, 334 periods reconciled to $0.00)](https://privatecredit.watch/bdc), [4,992 canonical borrowers and 2,027 OpenFIGI loan keys](https://privatecredit.watch/borrowers) (`canon`), [11 market denominators and 9 sealed `.pack.tar` bundles](https://privatecredit.watch/coverage) (`coverage` + `pack`), and [rebuilt private credit research charts](https://privatecredit.watch/research) (`benchmark` + WebAssembly). Agent endpoints: [`llms.txt`](https://privatecredit.watch/llms.txt) and [`.well-known/agent-card.json`](https://privatecredit.watch/.well-known/agent-card.json).

**Pairing with hosted data & MCPs:** The `cmdrvl` CLI and spine tools run locally on your own files with zero external calls. When a workflow also needs upstream SEC filings, governed warehouse tables, lineage, or counterparty screening, pair local runs with free [**Receipts MCP**](https://cmdrvl.com/tools/receipts/), keyed [**EDGAR**](https://cmdrvl.com/tools/edgar/) / [**Reveal**](https://cmdrvl.com/tools/reveal/) / [**Data**](https://cmdrvl.com/tools/data/) / [**Evidence**](https://cmdrvl.com/tools/evidence/) / [**Vigil**](https://cmdrvl.com/tools/vigil/) / [**Signet**](https://cmdrvl.com/tools/signet/) MCPs ([full catalog](https://cmdrvl.com/mcp-servers/)), or the pay-per-call [**x402 Evidence Pack API**](https://cmdrvl.com/x402/). See an end-to-end 7-boundary walkthrough in [AI Needs More Structure](https://cmdrvl.com/blog/ai-needs-more-structure/) and architecture tradeoffs in [Open AI Stack vs. Hosted Workspaces](https://cmdrvl.com/compare/).

---

## License

MIT.
