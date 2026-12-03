use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use evidence_protocol::v0::{
    control::{Boundary, EffectClass, Unknown, View},
    primitives::Blake3Hash,
};
use serde_json::{Value, json};

use crate::control::{self, Output, Result};

pub const TOOLS: &[(&str, &str)] = &[
    ("shape", "shape"),
    ("rvl", "rvl"),
    ("redline", "redline"),
    ("profile", "profile"),
    ("verify", "verify"),
    ("coverage", "coverage"),
    ("chart", "chart"),
    ("veil", "veil"),
    ("airlock", "airlock"),
    ("twinning", "twinning"),
    ("portal", "portal"),
    ("portal-compiler", "portal"),
    ("portal-gate", "portal"),
    ("covenant", "portal"),
    ("canon", "canon"),
    ("fingerprint", "fingerprint"),
    ("vacuum", "vacuum"),
    ("hashbytes", "cmdrvl-hash"),
    ("lock", "lock"),
    ("pack", "pack"),
    ("assess", "assess"),
    ("benchmark", "cmdrvl-benchmark"),
    ("decoding", "decoding"),
    ("em", ""),
];

fn home() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// A discovery probe has bounded output, a deadline and no stdin.
pub fn probe(executable: &Path, args: &[&str], timeout: Duration) -> Option<Vec<u8>> {
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut data = Vec::new();
        let _ = tx.send(stdout.take(262_145).read_to_end(&mut data).map(|_| data));
    });
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            if !status.success() {
                return None;
            }
            let data = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()?
                .ok()?;
            return (data.len() <= 262_144).then_some(data);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn json_probe(tool: &str, args: &[&str]) -> Option<Value> {
    let output = probe(&which::which(tool).ok()?, args, Duration::from_millis(120))?;
    serde_json::from_slice(&output).ok()
}

#[derive(Default)]
struct Active {
    available: bool,
    sandbox: bool,
    sandbox_twin: bool,
    sandbox_airlock: bool,
    twins: usize,
    gates: usize,
    policy_proxy: bool,
    strict_manifest: bool,
    in_flight: usize,
}

fn active() -> Active {
    let Some(ps) = ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
    else {
        return Active::default();
    };
    let started = Instant::now();
    let limit = Duration::from_millis(175);
    let columns = if cfg!(target_os = "macos") {
        "pid=,ppid=,ucomm="
    } else {
        "pid=,ppid=,comm="
    };
    let Some(output) = probe(ps, &["-ax", "-o", columns], limit) else {
        return Active::default();
    };
    let text = String::from_utf8_lossy(&output);
    let processes: BTreeMap<u32, (u32, &str)> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let pid = words.next()?.parse().ok()?;
            let parent = words.next()?.parse().ok()?;
            let exe = Path::new(words.next()?).file_name()?.to_str()?;
            Some((pid, (parent, exe)))
        })
        .collect();
    let mut result = Active {
        available: true,
        ..Active::default()
    };
    let mut ancestor = std::process::id();
    let mut veil_ancestor = None;
    for _ in 0..64 {
        let Some((parent, tool)) = processes.get(&ancestor) else {
            break;
        };
        if *tool == "veil" {
            veil_ancestor = Some(ancestor);
            break;
        }
        ancestor = *parent;
    }
    result.in_flight = processes
        .iter()
        .filter(|(pid, (_, tool))| **pid != std::process::id() && *tool == "cmdrvl")
        .count();
    let candidates: Vec<_> = processes
        .iter()
        .filter(|(pid, (_, tool))| {
            matches!(*tool, "twinning" | "airlock") || Some(**pid) == veil_ancestor
        })
        .take(64)
        .map(|(pid, _)| pid.to_string())
        .collect();
    if candidates.is_empty() {
        return result;
    }
    let Some(output) = probe(
        ps,
        &["-p", &candidates.join(","), "-o", "pid=,args="],
        limit.saturating_sub(started.elapsed()),
    ) else {
        result.available = false;
        return result;
    };
    let text = String::from_utf8_lossy(&output);
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let Some(pid) = words.next().and_then(|word| word.parse::<u32>().ok()) else {
            continue;
        };
        let Some((_, exe)) = processes.get(&pid) else {
            continue;
        };
        words.next();
        let args: Vec<_> = words.collect();
        let has = |value: &str| args.contains(&value);
        match *exe {
            "veil" if Some(pid) == veil_ancestor && args.first() == Some(&"sandbox") => {
                result.sandbox = true;
                result.sandbox_twin = has("--twin");
                result.sandbox_airlock =
                    args.windows(2).any(|pair| pair == ["--egress", "airlock"]);
            }
            "twinning" if has("--serve") || has("--run") || has("port") => result.twins += 1,
            "airlock" if args.first() == Some(&"gate") => {
                result.gates += 1;
                result.policy_proxy |= has("policy-proxy") || has("--mode=policy-proxy");
                result.strict_manifest |= has("strict-manifest") || has("--mode=strict-manifest");
            }
            _ => {}
        }
    }
    result
}

fn posture(active: &Active) -> Boundary {
    let enforcement = if active.sandbox_airlock {
        "sandbox+egress-airlock"
    } else if active.sandbox_twin {
        "sandbox+twin"
    } else if active.sandbox {
        "sandbox"
    } else {
        "unknown"
    };
    Boundary {
        enforcement: enforcement.into(),
        twin_mode: if active.sandbox_twin {
            "sandbox_twin"
        } else {
            "unbound"
        }
        .into(),
        attestation_mode: if active.sandbox_airlock && active.strict_manifest {
            "strict-manifest"
        } else if active.sandbox_airlock && active.policy_proxy {
            "policy-proxy"
        } else {
            "unknown"
        }
        .into(),
        local_reads: if active.sandbox {
            "sandbox_policy"
        } else {
            "unverified"
        }
        .into(),
        violations: Vec::new(),
    }
}

pub fn boundary() -> Boundary {
    posture(&active())
}

fn witness_tail() -> Option<Blake3Hash> {
    let ledger = env::var_os("EPISTEMIC_WITNESS")
        .map(PathBuf::from)
        .or_else(|| home().map(|home| home.join(".cmdrvl/state/witness/witness.jsonl")))?;
    if !fs::metadata(&ledger).ok()?.is_file() {
        return None;
    }
    let mut file = fs::File::open(ledger).ok()?;
    let len = file.metadata().ok()?.len();
    let offset = len.saturating_sub(65_536);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(65_536).read_to_end(&mut bytes).ok()?;
    let mut lines = bytes.split(|b| *b == b'\n');
    if offset > 0 {
        lines.next();
    }
    let last = lines.rfind(|line| !line.is_empty())?;
    serde_json::from_slice::<Value>(last).ok()?;
    Some(control::digest(last))
}

fn plugin_paths() -> BTreeMap<String, PathBuf> {
    let Some(path) = env::var_os("PATH") else {
        return BTreeMap::new();
    };
    let mut names = BTreeSet::new();
    for dir in env::split_paths(&path).take(128) {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let name = if cfg!(windows) {
                name.strip_suffix(".exe").unwrap_or(name)
            } else {
                name
            };
            if let Some(name) = name.strip_prefix("cmdrvl-")
                && crate::valid_plugin_name(name)
            {
                names.insert(name.to_owned());
            }
        }
    }
    names
        .into_iter()
        .filter_map(|name| {
            which::which(format!("cmdrvl-{name}"))
                .ok()
                .map(|path| (name, path))
        })
        .collect()
}

fn fleet_detail(paths: &BTreeMap<&str, PathBuf>) -> BTreeMap<String, Value> {
    thread::scope(|scope| {
        let tasks: Vec<_> = paths
            .iter()
            .map(|(&name, path)| {
                scope.spawn(move || {
                    let version = probe(path, &["--version"], Duration::from_millis(150))
                        .and_then(|out| String::from_utf8(out).ok())
                        .and_then(|line| {
                            line.split_whitespace()
                                .find(|s| {
                                    let v = s.trim_start_matches('v');
                                    v.as_bytes().first().is_some_and(u8::is_ascii_digit)
                                        && v.contains('.')
                                        && v.len() <= 32
                                        && v.bytes().all(|b| {
                                            b.is_ascii_alphanumeric() || b".-+".contains(&b)
                                        })
                                })
                                .map(str::to_owned)
                        });
                    let digest = control::file_digest(path).ok();
                    let health = if matches!(
                        name,
                        "portal" | "portal-compiler" | "portal-gate" | "covenant" | "em"
                    ) {
                        None
                    } else {
                        probe(path, &["doctor", "--json"], Duration::from_millis(150))
                            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                            .and_then(|body| {
                                body["healthy"].as_bool().or_else(|| body["ok"].as_bool())
                            })
                    };
                    (
                        name.to_owned(),
                        json!({"version": version, "digest": digest, "health": match health {
                            Some(true) => "healthy",
                            Some(false) => "unhealthy",
                            None if version.is_some() => "responding",
                            None => "unknown",
                        }}),
                    )
                })
            })
            .collect();
        tasks
            .into_iter()
            .filter_map(|task| task.join().ok())
            .collect()
    })
}

pub fn orient(output: Output, workspace: &Path, probe_plugins: bool) -> Result<i32> {
    control::preflight("orient", &output)?;
    let active = active();
    let mut report = control::report("orient", posture(&active));
    report.verdict = "ORIENTED".into();
    let paths: BTreeMap<_, _> = TOOLS
        .iter()
        .filter_map(|(tool, _)| which::which(tool).ok().map(|path| (*tool, path)))
        .collect();
    for &(tool, formula) in TOOLS {
        let present = paths.contains_key(tool);
        report.coverage.insert(
            tool.into(),
            if present { "available" } else { "missing" }.into(),
        );
        if !present {
            let id = format!("missing:{tool}");
            report.unknowns.push(Unknown {
                id: id.clone(),
                message: format!("{tool} missing from PATH"),
                can_change_answer: true,
            });
            if !formula.is_empty() {
                report.next_actions.push(control::action(
                    id,
                    EffectClass::ExternalIo,
                    "Install the missing spine tool",
                    "brew",
                    vec!["install".into(), format!("cmdrvl/tap/{formula}")],
                ));
            }
        }
    }
    let plugins = plugin_paths();
    let workspace_entries: Vec<_> = fs::read_dir(workspace)
        .into_iter()
        .flatten()
        .flatten()
        .take(256)
        .map(|entry| entry.path())
        .collect();
    let canon_sessions = workspace_entries
        .iter()
        .filter(|path| path.join("session/session.json").is_file())
        .count()
        + usize::from(workspace.join("session/session.json").is_file());
    report.refs.ledger = witness_tail();
    report.answer.insert(
        "fleet".into(),
        json!({
            "available": paths.keys().copied().collect::<Vec<_>>(),
            "missing": TOOLS.len() - paths.len(),
            "plugins": plugins.len()
        }),
    );
    report.answer.insert(
        "active_state".into(),
        json!({
            "twinning": active.available.then_some(active.twins),
            "airlock_gates": active.available.then_some(active.gates),
            "cmdrvl_runs": active.available.then_some(active.in_flight),
            "workspace_canon_sessions": canon_sessions
        }),
    );
    if output.view == View::Full || output.checkpoint {
        let mut plugin_details = BTreeMap::new();
        for (name, path) in plugins {
            let contract = probe_plugins
                .then(|| {
                    probe(&path, &["--describe"], Duration::from_millis(120))
                        .filter(|bytes| {
                            serde_json::from_slice::<spine_rules::contract::OperatorContract>(bytes)
                                .is_ok_and(|contract| contract.validate().is_empty())
                        })
                        .map(|bytes| control::digest(&bytes))
                })
                .flatten();
            plugin_details.insert(name, json!({"path":path,"operator_contract_ref":contract}));
        }
        let protected = json_probe("veil", &["config", "--json"]).and_then(|body| {
            body.pointer("/sensitivity/protected")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(|value| control::digest(value.as_bytes()))
                        .collect::<Vec<_>>()
                })
        });
        let profiles = json_probe("profile", &["list", "--json", "--no-witness"])
            .and_then(|body| body.pointer("/result/profiles")?.as_array().map(Vec::len));
        let fingerprint_count = paths.get("fingerprint").and_then(|path| {
            probe(
                path,
                &["--list", "--no-witness"],
                Duration::from_millis(120),
            )
            .map(|bytes| {
                bytes
                    .split(|byte| *byte == b'\n')
                    .filter(|line| !line.is_empty())
                    .count()
            })
        });
        let workspace_policy = ["portal.yaml", "portal.yml", "portal.json"]
            .into_iter()
            .find_map(|name| control::file_digest(&workspace.join(name)).ok());
        let count = |name: &str| {
            fs::read_dir(workspace.join(name))
                .ok()
                .map(|entries| entries.flatten().take(256).count())
        };
        report.answer.insert("fleet_details".into(), json!({
            "tools": fleet_detail(&paths), "plugins": plugin_details, "frozen_profiles": profiles,
            "workspace_fingerprints":count("fingerprints"), "workspace_registries":count("registries"),
            "workspace_champions":count("champions"), "fingerprint_count":fingerprint_count,
            "workspace_portal_policy_ref":workspace_policy, "protected_rule_refs":protected
        }));
    }
    control::finish(report, output, BTreeMap::new(), None)
}
