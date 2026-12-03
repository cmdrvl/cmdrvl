use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use evidence_protocol::v0::{
    control::{
        Boundary, Budget, Control, ControlSchema, Delta, EffectClass, Handoff, HandoffSchema,
        Invocation, NextAction, Refs, State, View,
    },
    primitives::Blake3Hash,
};
use serde_json::Value;

const PAGE_SIZE: usize = 4;
const MAX_CAPSULE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct Fault(pub &'static str, pub String);

impl From<io::Error> for Fault {
    fn from(_: io::Error) -> Self {
        Self("E_IO", "Could not read or write a local artifact".into())
    }
}

impl From<serde_json::Error> for Fault {
    fn from(_: serde_json::Error) -> Self {
        Self("E_JSON", "Invalid or unreadable JSON artifact".into())
    }
}

pub type Result<T> = std::result::Result<T, Fault>;

#[derive(Args, Default)]
pub struct Output {
    #[arg(long)]
    pub json: bool,
    /// Project a brief, delta, frontier, or full control report.
    #[arg(long, default_value = "brief", value_parser = parse_view)]
    pub view: View,
    /// Prior handoff content reference for a delta.
    #[arg(long)]
    pub since: Option<String>,
    /// Start at this offset in the frontier.
    #[arg(long)]
    pub cursor: Option<usize>,
    /// Save a local checkpoint and print its content reference.
    #[arg(long)]
    pub checkpoint: bool,
}

fn parse_view(view: &str) -> std::result::Result<View, String> {
    match view {
        "brief" => Ok(View::Brief),
        "delta" => Ok(View::Delta),
        "frontier" => Ok(View::Frontier),
        "full" => Ok(View::Full),
        _ => Err("expected brief, delta, frontier, or full".into()),
    }
}

pub fn digest(bytes: &[u8]) -> Blake3Hash {
    Blake3Hash::try_from(format!("blake3:{}", blake3::hash(bytes))).expect("BLAKE3 format")
}

pub fn file_digest(path: &Path) -> Result<Blake3Hash> {
    if !fs::metadata(path)?.is_file() {
        return Err(Fault("E_INPUT", "Expected an ordinary input file".into()));
    }
    let file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Blake3Hash::try_from(format!("blake3:{}", hasher.finalize()))
        .map_err(|_| Fault("E_INPUT", "Invalid content hash".into()))
}

pub fn input_hashes(paths: &[PathBuf]) -> Result<BTreeMap<String, Blake3Hash>> {
    paths
        .iter()
        .map(|path| {
            let absolute = std::path::absolute(path)?;
            let locator = absolute
                .to_str()
                .ok_or_else(|| Fault("E_INPUT", "Checkpoint needs UTF-8 input paths".into()))?;
            Ok((locator.to_owned(), file_digest(&absolute)?))
        })
        .collect()
}

pub fn report(workflow: &str, boundary: Boundary) -> Control {
    Control {
        schema: ControlSchema::V0,
        view: View::Full,
        run_id: digest(workflow.as_bytes()),
        state: State::Clean,
        verdict: "OK".into(),
        boundary,
        answer: BTreeMap::from([("workflow".into(), Value::from(workflow))]),
        coverage: BTreeMap::new(),
        unknowns: Vec::new(),
        budget: Budget::default(),
        delta: None,
        next_actions: Vec::new(),
        refs: Refs::default(),
    }
}

pub fn action(
    id: String,
    effect_class: EffectClass,
    reason: &str,
    bin: &str,
    argv: Vec<String>,
) -> NextAction {
    NextAction {
        closes_unknowns: vec![id.clone()],
        action_id: id,
        effect_class,
        reason: reason.into(),
        authority_delta: Vec::new(),
        cost_bound: BTreeMap::new(),
        command: std::iter::once(bin)
            .chain(argv.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" "),
        invocation: Invocation {
            bin: bin.into(),
            argv,
        },
    }
}

pub fn validate(output: &Output) -> Result<()> {
    if (output.view == View::Delta) != output.since.is_some()
        || (output.cursor.is_some() && output.view != View::Frontier)
    {
        return Err(Fault(
            "E_USAGE",
            "Use --since with --view delta and --cursor with --view frontier".into(),
        ));
    }
    Ok(())
}

pub fn preflight(workflow: &str, output: &Output) -> Result<()> {
    validate(output)?;
    if let Some(reference) = &output.since {
        let (_, capsule) = read_capsule(reference)?;
        if capsule
            .control
            .answer
            .get("workflow")
            .and_then(Value::as_str)
            != Some(workflow)
        {
            return Err(Fault(
                "E_HANDOFF",
                "Prior checkpoint is from a different workflow".into(),
            ));
        }
    }
    Ok(())
}

pub fn finish(
    mut report: Control,
    output: Output,
    inputs: BTreeMap<String, Blake3Hash>,
    inquiry: Option<(PathBuf, Vec<u8>)>,
) -> Result<i32> {
    validate(&output)?;
    report.run_id = digest(&serde_json::to_vec(&serde_json::to_value(&report)?)?);
    let previous = output.since.as_deref().map(read_capsule).transpose()?;
    if let Some((_, old)) = &previous
        && report.answer.get("workflow") != old.control.answer.get("workflow")
    {
        return Err(Fault(
            "E_HANDOFF",
            "Prior checkpoint is from a different workflow".into(),
        ));
    }
    if output.checkpoint {
        verify_inputs(&inputs)?;
        let mut saved = report.clone();
        if output.view == View::Frontier {
            let count = saved
                .unknowns
                .iter()
                .filter(|item| item.can_change_answer)
                .count();
            saved.refs.frontier_cursor = Some(
                output
                    .cursor
                    .unwrap_or(0)
                    .saturating_add(PAGE_SIZE)
                    .min(count),
            );
        }
        let capsule = Handoff {
            schema: HandoffSchema::V0,
            control: saved,
            inputs,
            previous: previous.as_ref().map(|(hash, _)| hash.clone()),
        };
        let bytes = serde_json::to_vec(&serde_json::to_value(&capsule)?)?;
        if bytes.len() as u64 > MAX_CAPSULE_BYTES {
            return Err(Fault(
                "E_HANDOFF",
                "Checkpoint exceeds the local size limit".into(),
            ));
        }
        let hash = digest(&bytes);
        let path = capsule_path(&hash)?;
        fs::create_dir_all(path.parent().ok_or_else(invalid_capsule)?)?;
        write_once(&path, &bytes, true)?;
        report.refs.handoff = Some(hash);
    }
    if let Some((path, bytes)) = inquiry {
        write_once(&path, &bytes, false)?;
    }

    let report = project(report, output.view, output.cursor, previous);
    emit(&report, output.json)
}

fn project(
    mut report: Control,
    view: View,
    cursor: Option<usize>,
    previous: Option<(Blake3Hash, Handoff)>,
) -> Control {
    report.view = view;
    match view {
        View::Full => {
            report.refs.frontier_cursor = None;
        }
        View::Brief => {
            let omitted = report.unknowns.len().saturating_sub(2);
            report.unknowns.truncate(2);
            report.next_actions.truncate(1);
            report
                .coverage
                .retain(|_, status| status != "missing" && status != "available");
            if omitted != 0 {
                report
                    .answer
                    .insert("more_unknowns".into(), Value::from(omitted));
            }
            report.answer.remove("reports");
            report.answer.remove("fleet_details");
        }
        View::Frontier => {
            let start = cursor.or(report.refs.frontier_cursor).unwrap_or(0);
            report.unknowns.retain(|item| item.can_change_answer);
            let next = start.saturating_add(PAGE_SIZE);
            let total = report.unknowns.len();
            report.unknowns = report
                .unknowns
                .into_iter()
                .skip(start)
                .take(PAGE_SIZE)
                .collect();
            report.next_actions.retain(|action| {
                report
                    .unknowns
                    .iter()
                    .any(|item| action.closes_unknowns.contains(&item.id))
            });
            report.refs.frontier_cursor = (next < total).then_some(next);
            report.answer.retain(|key, _| key == "workflow");
            report.coverage.clear();
        }
        View::Delta => {
            if let Some((hash, old)) = previous {
                report.delta = Some(delta(hash, &old.control, &report));
            }
            report.answer.retain(|key, _| key == "workflow");
            report.answer.insert(
                "remaining_blockers".into(),
                Value::from(
                    report
                        .unknowns
                        .iter()
                        .filter(|item| item.can_change_answer)
                        .count(),
                ),
            );
            report.coverage.clear();
            report.unknowns.clear();
            report.next_actions.clear();
        }
    }
    report
}

fn delta(prev_ref: Blake3Hash, old: &Control, new: &Control) -> Delta {
    let old_ids: BTreeSet<_> = old.unknowns.iter().map(|item| &item.id).collect();
    let new_ids: BTreeSet<_> = new.unknowns.iter().map(|item| &item.id).collect();
    let coverage_keys: BTreeSet<_> = old.coverage.keys().chain(new.coverage.keys()).collect();
    let budget_keys: BTreeSet<_> = old
        .budget
        .consumed
        .keys()
        .chain(new.budget.consumed.keys())
        .collect();
    Delta {
        prev_ref,
        resolved: old_ids
            .difference(&new_ids)
            .map(|id| (*id).clone())
            .collect(),
        new_regressions: new
            .unknowns
            .iter()
            .filter(|item| !old.unknowns.contains(item))
            .cloned()
            .collect(),
        coverage_delta: coverage_keys
            .into_iter()
            .filter_map(|key| {
                let (before, after) = (old.coverage.get(key), new.coverage.get(key));
                (before != after).then(|| (key.clone(), after.cloned()))
            })
            .collect(),
        budget_delta: budget_keys
            .into_iter()
            .filter_map(|key| {
                let count = |report: &Control| {
                    i64::try_from(report.budget.consumed.get(key).copied().unwrap_or(0))
                        .unwrap_or(i64::MAX)
                };
                let change = count(new) - count(old);
                (change != 0).then(|| (key.clone(), change))
            })
            .collect(),
    }
}

pub fn load(reference: &str, output: Output) -> Result<i32> {
    validate(&output)?;
    if output.checkpoint || output.view == View::Delta {
        return Err(Fault(
            "E_USAGE",
            "Handoff load accepts brief, frontier, and full views".into(),
        ));
    }
    let (hash, capsule) = read_capsule(reference)?;
    verify_inputs(&capsule.inputs)?;
    let mut report = project(capsule.control, output.view, output.cursor, None);
    report.refs.handoff = Some(hash);
    emit(&report, output.json)
}

fn emit(report: &Control, machine: bool) -> Result<i32> {
    if machine {
        let mut out = io::stdout().lock();
        serde_json::to_writer(&mut out, report)?;
        writeln!(out)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "{}", report.verdict)?;
        for (name, value) in &report.answer {
            writeln!(out, "{name}: {value}")?;
        }
        for item in &report.unknowns {
            writeln!(out, "{}: {}", item.id, item.message)?;
        }
        for action in &report.next_actions {
            writeln!(out, "Next: {}", action.command)?;
        }
        if let Some(hash) = &report.refs.handoff {
            writeln!(out, "Handoff: {hash}")?;
        }
    }
    Ok(match report.state {
        State::Clean => 0,
        State::Negative => 1,
        State::Refused => 2,
    })
}

fn invalid_capsule() -> Fault {
    Fault("E_HANDOFF", "Invalid or unavailable local handoff".into())
}

fn capsule_path(hash: &Blake3Hash) -> Result<PathBuf> {
    let root = std::env::var_os("CMDRVL_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cmdrvl/state/cmdrvl"))
        })
        .ok_or_else(invalid_capsule)?;
    let name = hash
        .as_str()
        .strip_prefix("blake3:")
        .ok_or_else(invalid_capsule)?;
    Ok(root.join("handoffs").join(format!("{name}.json")))
}

fn read_capsule(reference: &str) -> Result<(Blake3Hash, Handoff)> {
    let hash = Blake3Hash::try_from(reference.to_owned()).map_err(|_| invalid_capsule())?;
    let path = capsule_path(&hash)?;
    if !fs::metadata(&path)
        .map_err(|_| invalid_capsule())?
        .is_file()
    {
        return Err(invalid_capsule());
    }
    let file = File::open(path).map_err(|_| invalid_capsule())?;
    let mut bytes = Vec::new();
    file.take(MAX_CAPSULE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CAPSULE_BYTES || digest(&bytes) != hash {
        return Err(Fault(
            "E_HANDOFF_DRIFT",
            "Checkpoint content does not match its reference".into(),
        ));
    }
    Ok((
        hash,
        serde_json::from_slice(&bytes).map_err(|_| invalid_capsule())?,
    ))
}

pub fn verify_inputs(inputs: &BTreeMap<String, Blake3Hash>) -> Result<()> {
    for (path, expected) in inputs {
        if file_digest(Path::new(path)).ok().as_ref() != Some(expected) {
            return Err(Fault(
                "E_HANDOFF_DRIFT",
                "A checkpoint input changed or is unavailable".into(),
            ));
        }
    }
    Ok(())
}

pub fn write_once(path: &Path, bytes: &[u8], idempotent: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            if idempotent && fs::read(path).is_ok_and(|existing| existing == bytes) {
                Ok(())
            } else {
                Err(Fault(
                    "E_OUTPUT_EXISTS",
                    "The output path already exists".into(),
                ))
            }
        }
        Err(error) => Err(error.error.into()),
    }
}
