# cmdrvl

> *One CLI front door for deterministic, agent-native data workflows.*

Install the wrapper and the three tools used by `diff` from the CMD+RVL Homebrew tap.

```bash
brew install cmdrvl/tap/cmdrvl
```

Prebuilt binaries and signed checksums are available on the [GitHub Releases page](https://github.com/cmdrvl/cmdrvl/releases). To build from a checkout, run `cargo install --locked --path .`.

If you already have a different `cmdrvl` earlier on PATH, run the Homebrew binary directly with `"$(brew --prefix)/bin/cmdrvl" --version`.

```bash
cmdrvl doctor --json
cmdrvl diff old.parquet new.parquet --key loan_id --json
cmdrvl diff old.md new.md --json
```

For CSV, TSV, JSONL, Parquet, and Excel, `diff` runs `shape` first. If the tables are compatible, it returns the `rvl` report. Otherwise it returns the `shape` result and stops. Plain text, Markdown, and HTML use `redline`. The wrapper preserves each tool's report format, redacts data values by default, and disables witness recording for diff. Exit 0 indicates a positive result, 1 indicates a domain result such as a change or incompatible inputs, and 2 indicates a refusal or usage error.

Use `cmdrvl capabilities --json` or `cmdrvl --describe` for the same embedded operator contract, `cmdrvl --schema` for the doctor schema, and `cmdrvl robot-docs guide` for agent instructions. `cmdrvl --robot-triage` reports which diff tools are present on PATH and how to install missing tools. Built-in discovery does not run the discovered executables.

External commands installed as `cmdrvl-<name>` on PATH receive the arguments after `cmdrvl <name>`. Built-in names take precedence. Extensions control their own output, side effects, and exit status.

> **Looking for zero-install browser verification?** Use **[`@cmdrvl/web`](https://github.com/cmdrvl/web)** to run the same Rust verification engines (`verify ground`, `redline`, `SHA-256`, `BLAKE3`) directly in a browser tab or Claude Artifact with zero server and zero file uploads. Use `cmdrvl` and the CLI suite below for local terminal workflows, AI coding agents, CI pipelines, and large datasets.

For the full end-to-end architectural blueprint — the **L0–L10 Epistemic Tower**, **Boundary Plane (`veil` + `airlock`)**, **Counterfactual Twin Plane (`twinning`)**, **Fractal `control.v0` Grammar**, **4 Accretion Ratchets**, and **Multi-Agent Handoff** — see **[docs/SYSTEM_ARCHITECTURE.md](./docs/SYSTEM_ARCHITECTURE.md)**.

---

## Why `cmdrvl` exists

The CMD+RVL spine ships focused, deterministic Rust tools — `shape`, `rvl`, `redline`, `profile`, `verify`, `coverage`, `benchmark`, `assess`, `fingerprint`, `vacuum`, `hashbytes`, `lock`, `pack`, `canon`, `chart`, `portal` (`portal-compiler`, `portal-gate`, `covenant`), `decoding`, `twinning`, `veil`, and `airlock` — so AI coding agents get **verifiable facts instead of guesses** about data.

Chaining standalone binaries works for custom pipelines, but an agent in the driver's seat needs **one cold-start orientation call, one token-bounded control grammar (`brief` / `delta` / `frontier`), typed `next_actions[]`, and zero-ceremony composition** across local checks, synthetic twins, and sealed receipts without leaking raw sensitive data into model context.

`cmdrvl` is that front door.

---

## Planned surface

```bash
# 1. One-call cold-start orientation (boundary posture + installed fleet + active state + safe next actions)
cmdrvl orient --json
cmdrvl doctor --json
cmdrvl capabilities --json

# 2. Zero-retention single-file structural inspection (CSV, TSV, JSONL, Parquet, XLSX)
cmdrvl inspect data.xlsx --sheet Holdings --view brief --json

# 3. Structural comparability gate + minimal change explanation (shape -> rvl for tabular; redline for HTML/prose)
cmdrvl diff old.parquet new.parquet --key loan_id --view brief --json
cmdrvl diff old.parquet new.parquet --key loan_id --view delta --since blake3:... --json
cmdrvl diff fy2025-10k.htm fy2026-10k.htm --view brief --json

# 4. Declared constraint checks, coverage adequacy, quote grounding, and grounded charts (verify, coverage, chart)
cmdrvl check data.parquet --rules rules.yaml --coverage spec.yaml --json
cmdrvl ground --claims claims.jsonl --bind filing=fy2026-10k.htm --lock source.lock.json --json
cmdrvl chart render margins.yaml --data margins.csv --lock source.lock.json --assess assess.json --svg out.svg --png out.png --json

# 5. Ephemeral synthetic twin & sealed zero-retention agent workstation (twinning + veil + airlock)
cmdrvl twin up --schema schema.sql --port 0 --json
cmdrvl sandbox --twin --egress airlock -- claude

# 6. Sealed, offline-verifiable receipt, boundary-gated publish, and 6-month cold re-verification (portal + airlock + covenant + pack)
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

See [github.com/cmdrvl](https://github.com/cmdrvl) for the full tool catalog, and the [Agent Operator Guide (`AGENT_PROMPT.md`)](https://github.com/cmdrvl/.github/blob/main/profile/AGENT_PROMPT.md) or [System Prompt (`SYSTEM_PROMPT.md`)](https://github.com/cmdrvl/.github/blob/main/profile/SYSTEM_PROMPT.md) for AI coding agent usage.

---

## License

MIT.
