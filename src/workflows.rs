use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use clap::{Args, Subcommand};
use evidence_protocol::v0::{
    control::{Control, EffectClass, State, Unknown},
    inquiry::{
        Completion, DateWindow, IdentityTarget, Inquiry, InquirySchema, Lenses,
        Output as InquiryOutput, Question, RequestedAuthority, SourcePolicy, Universe,
    },
    primitives::{Blake3Hash, Budget, ConnectorAuthority, Disclosure, ModelContext},
};
use serde_json::{Value, json};

use crate::control::{self, Fault, Output, Result};

#[derive(Args)]
pub struct Options {
    #[command(flatten)]
    pub output: Output,
    /// Include the leaf report after veil authorizes all declared inputs.
    #[arg(long)]
    explicit: bool,
    /// Write a local-artifact inquiry without overwriting an existing file.
    #[arg(long)]
    emit_inquiry: Option<PathBuf>,
}

#[derive(Args)]
pub struct Diff {
    old: PathBuf,
    new: PathBuf,
    #[arg(long, value_delimiter = ',', conflicts_with = "profile")]
    key: Vec<String>,
    #[arg(long)]
    profile: Option<PathBuf>,
    #[arg(long)]
    sheet: Option<String>,
    #[arg(long)]
    non_numeric: bool,
    #[command(flatten)]
    pub options: Options,
}

#[derive(Args)]
pub struct Inspect {
    file: PathBuf,
    #[arg(long, value_delimiter = ',')]
    key: Vec<String>,
    #[arg(long)]
    sheet: Option<String>,
    #[command(flatten)]
    pub options: Options,
}

#[derive(Args)]
pub struct Check {
    file: PathBuf,
    /// Compiled constraints or a YAML/JSON verify rules document.
    #[arg(long, required_unless_present = "coverage")]
    rules: Option<PathBuf>,
    #[arg(long, required_unless_present = "rules")]
    coverage: Option<PathBuf>,
    #[arg(long)]
    lock: Vec<PathBuf>,
    #[command(flatten)]
    pub options: Options,
}

#[derive(Args)]
pub struct Ground {
    #[arg(long)]
    claims: PathBuf,
    #[arg(long, required = true, value_parser = parse_binding)]
    bind: Vec<Binding>,
    #[arg(long)]
    lock: Vec<PathBuf>,
    #[command(flatten)]
    pub options: Options,
}

#[derive(Clone)]
struct Binding {
    name: String,
    path: PathBuf,
}

impl Binding {
    fn arg(&self) -> OsString {
        let mut value = OsString::from(format!("{}=", self.name));
        value.push(&self.path);
        value
    }
}

fn parse_binding(value: &str) -> std::result::Result<Binding, String> {
    let (name, path) = value.split_once('=').ok_or("expected NAME=FILE")?;
    if name.is_empty() || path.is_empty() {
        return Err("expected a nonempty NAME and FILE".into());
    }
    Ok(Binding {
        name: name.into(),
        path: path.into(),
    })
}

#[derive(Subcommand)]
pub enum Chart {
    Render {
        spec: PathBuf,
        #[command(flatten)]
        args: ChartArgs,
    },
    Audit {
        artifact: PathBuf,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[command(flatten)]
        args: ChartArgs,
    },
    Verify {
        #[arg(long)]
        spec: Option<PathBuf>,
        #[command(flatten)]
        args: ChartArgs,
    },
}

#[derive(Args)]
pub struct ChartArgs {
    #[arg(long)]
    data: Option<PathBuf>,
    #[arg(long)]
    lock: Vec<PathBuf>,
    #[arg(long)]
    assess: Option<PathBuf>,
    #[arg(long)]
    svg: Option<PathBuf>,
    #[arg(long)]
    png: Option<PathBuf>,
    #[command(flatten)]
    options: Options,
}

fn usage(message: &str) -> Fault {
    Fault("E_USAGE", message.into())
}

struct Workflow {
    control: Control,
    options: Options,
    inputs: BTreeMap<String, Blake3Hash>,
}

impl Workflow {
    fn begin(name: &str, options: Options, paths: Vec<PathBuf>) -> Result<Self> {
        control::preflight(name, &options.output)?;
        if let Some(path) = &options.emit_inquiry
            && path.try_exists()?
        {
            return Err(Fault(
                "E_OUTPUT_EXISTS",
                "The inquiry path already exists".into(),
            ));
        }
        if options.explicit {
            if options.output.checkpoint || options.emit_inquiry.is_some() {
                return Err(usage(
                    "Explicit output cannot be saved in a checkpoint or inquiry",
                ));
            }
            authorize_explicit(&paths)?;
        }
        let inputs = if options.output.checkpoint || options.emit_inquiry.is_some() {
            control::input_hashes(&paths)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            control: control::report(name, crate::orient::boundary()),
            options,
            inputs,
        })
    }

    fn record(&mut self, id: &str, run: Leaf) {
        let Leaf { code, body } = run;
        let verdict = body
            .get("outcome")
            .or_else(|| body.get("verdict"))
            .and_then(Value::as_str)
            .filter(|value| safe_code(value))
            .unwrap_or(match code {
                0 => "PASS",
                1 => "NEGATIVE",
                _ => "REFUSAL",
            });
        let stage = match code {
            0 => State::Clean,
            1 => State::Negative,
            _ => State::Refused,
        };
        if self.control.state == State::Clean || stage == State::Refused {
            self.control.state = stage;
            self.control.verdict = verdict.into();
        }
        self.control.coverage.insert(id.into(), verdict.into());
        if code != 0 {
            let failure = body
                .pointer("/refusal/code")
                .and_then(Value::as_str)
                .filter(|value| safe_code(value))
                .unwrap_or(verdict);
            if code == 2 {
                self.control.verdict = failure.into();
            }
            let unknown_id = format!("{id}:{failure}");
            self.control.unknowns.push(Unknown {
                id: unknown_id.clone(),
                message: format!("{id} reported {failure}"),
                can_change_answer: true,
            });
            if failure == "E_NEED_KEY" {
                self.control.next_actions.push(control::action(
                    unknown_id,
                    EffectClass::PureRead,
                    "Identify a stable key with cmdrvl inspect",
                    "cmdrvl",
                    vec!["inspect".into(), "--help".into()],
                ));
            }
        }
        let summary = summarize(id, &body);
        if !summary.is_null() {
            self.control.answer.insert(id.into(), summary);
        }
        let reports = self
            .control
            .answer
            .entry("reports".into())
            .or_insert_with(|| json!({}));
        let details = public_details(id, &body);
        let bytes = details.to_string();
        self.control
            .refs
            .artifacts
            .insert(id.into(), control::digest(bytes.as_bytes()));
        reports[id] = if self.options.explicit { body } else { details };
        *self
            .control
            .budget
            .consumed
            .entry("tool_calls".into())
            .or_default() += 1;
    }

    fn complete(mut self) -> Result<i32> {
        let inquiry = if let Some(path) = self.options.emit_inquiry {
            control::verify_inputs(&self.inputs)?;
            let bytes = inquiry(&self.control, &self.inputs)?;
            self.control.refs.inquiry = Some(control::digest(&bytes));
            self.options.output.checkpoint = true;
            Some((path, bytes))
        } else {
            None
        };
        control::finish(self.control, self.options.output, self.inputs, inquiry)
    }
}

fn safe_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn take_numbers(value: &Value) -> Value {
    Value::Object(
        value
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, value)| {
                key.len() <= 40
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && (value.is_number() || value.is_boolean())
            })
            .take(24)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

fn summarize(id: &str, body: &Value) -> Value {
    match id {
        "inspect" => {
            json!({"rows":body.pointer("/result/row_count"),"columns":body.pointer("/result/column_count")})
        }
        "shape" | "key" => json!({
            "common_columns":body.pointer("/checks/schema_overlap/columns_common"),
            "old_rows":body.pointer("/checks/row_granularity/rows_old"),
            "new_rows":body.pointer("/checks/row_granularity/rows_new"),
            "unique_old":body.pointer("/checks/key_viability/unique_old"),
            "unique_new":body.pointer("/checks/key_viability/unique_new")
        }),
        "coverage" => json!({
            "universe": take_numbers(&body["metrics"]["universe"]),
            "sample": take_numbers(&body["metrics"]["sample_adequacy"])
        }),
        "chart" => {
            let mut artifacts = BTreeMap::new();
            for kind in ["svg", "png"] {
                if let Some(hash) = body["outputs"][kind]["sha256"]
                    .as_str()
                    .filter(|hash| valid_hash(hash))
                {
                    artifacts.insert(kind, hash);
                }
            }
            json!({"audit": take_numbers(&body["audit"]), "artifacts": artifacts})
        }
        _ => {
            let summary = take_numbers(
                body.get("summary")
                    .or_else(|| body.get("counts"))
                    .unwrap_or(&Value::Null),
            );
            if summary.as_object().is_some_and(|obj| obj.is_empty()) {
                Value::Null
            } else {
                summary
            }
        }
    }
}

fn valid_hash(value: &str) -> bool {
    let hex = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("blake3:"))
        .unwrap_or(value);
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn public_details(id: &str, body: &Value) -> Value {
    let version = body.get("version").and_then(Value::as_str).filter(|s| {
        s.len() <= 48
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b))
    });
    let mut details = json!({"version": version, "summary": summarize(id, body)});
    if id == "inspect" {
        details["key_candidates"] = Value::Array(
            body.pointer("/result/key_candidates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(take_numbers)
                .collect(),
        );
        details["columns"] = Value::Array(
            body.pointer("/result/columns")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|column| {
                    let mut stats = take_numbers(column);
                    stats["type"] = match column.get("type").and_then(Value::as_str) {
                        Some(kind @ ("number" | "text" | "boolean" | "date" | "datetime")) => {
                            Value::from(kind)
                        }
                        _ => Value::from("unknown"),
                    };
                    stats
                })
                .collect(),
        );
    }
    details
}

fn authorize_explicit(paths: &[PathBuf]) -> Result<()> {
    let fail = || {
        Fault(
            "E_BOUNDARY",
            "Veil did not authorize explicit output for each input".into(),
        )
    };
    let veil = which::which("veil").map_err(|_| fail())?;
    for path in paths {
        let absolute = path.canonicalize().map_err(|_| fail())?;
        let path = absolute.to_str().ok_or_else(fail)?;
        let bytes = crate::orient::probe(
            &veil,
            &["test", "--json", "--", path],
            Duration::from_millis(250),
        )
        .ok_or_else(fail)?;
        let decision: Value = serde_json::from_slice(&bytes).map_err(|_| fail())?;
        if decision.pointer("/decision/action").and_then(Value::as_str) != Some("allow") {
            return Err(fail());
        }
    }
    Ok(())
}

struct Leaf {
    code: i32,
    body: Value,
}

fn child(tool: &str, args: &[OsString]) -> Result<Leaf> {
    let path = which::which(tool).map_err(|_| {
        let hint = crate::orient::TOOLS
            .iter()
            .find(|(name, _)| *name == tool)
            .map(|(_, formula)| *formula)
            .unwrap_or(tool);
        Fault(
            "E_TOOL_MISSING",
            format!("Install {tool}: brew install cmdrvl/tap/{hint}"),
        )
    })?;
    let output = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| Fault("E_TOOL_EXEC", format!("Could not run {tool}")))?;
    let code = output.status.code().unwrap_or(2);
    let body = serde_json::from_slice(&output.stdout).map_err(|_| {
        Fault(
            "E_TOOL_REPORT",
            format!("{tool} did not return a JSON report"),
        )
    })?;
    Ok(Leaf {
        code: if code <= 1 { code } else { 2 },
        body,
    })
}

fn flag(args: &mut Vec<OsString>, name: &str, value: impl AsRef<OsStr>) {
    args.push(name.into());
    args.push(value.as_ref().to_owned());
}

fn leaf_args(subcommand: Option<&str>, explicit: bool) -> Vec<OsString> {
    subcommand
        .into_iter()
        .chain(["--json", "--no-witness"])
        .chain(explicit.then_some("--explicit"))
        .map(Into::into)
        .collect()
}

fn table_format(path: &Path) -> Option<&'static str> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "csv" => Some("csv"),
        "tsv" => Some("tsv"),
        "jsonl" | "ndjson" => Some("jsonl"),
        "parquet" => Some("parquet"),
        "xlsx" | "xls" => Some("xlsx"),
        _ => None,
    }
}

fn is_document(path: &Path) -> bool {
    path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "html" | "htm" | "txt" | "md" | "markdown" | "xml"
        )
    })
}

fn validate_keys(keys: &[String]) -> Result<()> {
    let unique: BTreeSet<_> = keys.iter().collect();
    if unique.len() != keys.len() || keys.iter().any(|key| key.trim().is_empty()) {
        return Err(usage("Key components must be nonempty and unique"));
    }
    Ok(())
}

struct Composite {
    _dir: tempfile::TempDir,
    frozen: PathBuf,
}

fn composite(file: &Path, keys: &[String], sheet: Option<&str>) -> Result<Composite> {
    let format = table_format(file).ok_or_else(|| usage("Expected a tabular input"))?;
    let dir = tempfile::tempdir()?;
    let draft = dir.path().join("draft.yaml");
    let keyed = dir.path().join("keyed.yaml");
    let frozen = dir.path().join("profile.yaml");
    let mut args = leaf_args(Some("draft"), false);
    args.insert(1, "init".into());
    flag(&mut args, "--format", format);
    flag(&mut args, "--out", &draft);
    if let Some(sheet) = sheet {
        flag(&mut args, "--sheet", sheet);
    }
    args.extend(["--".into(), file.as_os_str().into()]);
    if child("profile", &args)?.code != 0 {
        return Err(Fault(
            "E_PROFILE",
            "Could not draft a composite-key profile".into(),
        ));
    }
    let mut draft: serde_yaml::Value = serde_yaml::from_slice(&fs::read(&draft)?)
        .map_err(|_| Fault("E_PROFILE", "Profile draft is unreadable".into()))?;
    draft["key"] = serde_yaml::to_value(keys)
        .map_err(|_| Fault("E_PROFILE", "Invalid composite key".into()))?;
    let contents = serde_yaml::to_string(&draft)
        .map_err(|_| Fault("E_PROFILE", "Could not encode composite key".into()))?;
    control::write_once(&keyed, contents.as_bytes(), false)?;
    let mut args = leaf_args(Some("freeze"), false);
    flag(&mut args, "--family", "cmdrvl.composite");
    flag(&mut args, "--version", "1");
    flag(&mut args, "--out", &frozen);
    args.extend(["--".into(), keyed.into()]);
    if child("profile", &args)?.code != 0 {
        return Err(Fault(
            "E_PROFILE",
            "Composite key is incompatible with the input columns".into(),
        ));
    }
    Ok(Composite { _dir: dir, frozen })
}

fn compare(
    tool: &str,
    paths: [&Path; 2],
    key: &[String],
    profile: Option<&Path>,
    sheet: Option<&str>,
    non_numeric: bool,
    explicit: bool,
) -> Result<Leaf> {
    let mut args = leaf_args(None, explicit);
    if let Some(path) = profile {
        flag(&mut args, "--profile", path);
    } else if let [key] = key {
        flag(&mut args, "--key", key);
    }
    if let Some(sheet) = sheet {
        flag(&mut args, "--sheet", sheet);
    }
    if non_numeric && tool == "rvl" {
        args.push("--non-numeric".into());
    }
    args.push("--".into());
    args.extend(paths.map(|p| p.as_os_str().into()));
    child(tool, &args)
}

pub fn diff(args: Diff) -> Result<i32> {
    validate_keys(&args.key)?;
    let table = table_format(&args.old).is_some() && table_format(&args.new).is_some();
    let documents = is_document(&args.old) && is_document(&args.new);
    if !table && !documents {
        return Err(Fault(
            "E_FORMAT",
            "Use two supported tables or two supported documents".into(),
        ));
    }
    let table_options =
        !args.key.is_empty() || args.profile.is_some() || args.sheet.is_some() || args.non_numeric;
    if !table && table_options {
        return Err(usage("Table options require two tabular inputs"));
    }
    let mut inputs = vec![args.old.clone(), args.new.clone()];
    inputs.extend(args.profile.iter().cloned());
    let paths = [args.old.as_path(), args.new.as_path()];
    let mut workflow = Workflow::begin("diff", args.options, inputs)?;
    let explicit = workflow.options.explicit;
    if !table {
        workflow.record(
            "redline",
            compare("redline", paths, &[], None, None, false, explicit)?,
        );
        return workflow.complete();
    }
    let generated = (args.key.len() > 1)
        .then(|| composite(&args.old, &args.key, args.sheet.as_deref()))
        .transpose()?;
    let profile = args
        .profile
        .as_deref()
        .or_else(|| generated.as_ref().map(|value| value.frozen.as_path()));
    for tool in ["shape", "rvl"] {
        let result = compare(
            tool,
            paths,
            &args.key,
            profile,
            args.sheet.as_deref(),
            args.non_numeric,
            explicit,
        )?;
        let code = result.code;
        workflow.record(tool, result);
        if code != 0 {
            break;
        }
    }
    workflow.complete()
}

pub fn inspect(args: Inspect) -> Result<i32> {
    validate_keys(&args.key)?;
    if table_format(&args.file).is_none() {
        return Err(usage("Inspect expects a supported table"));
    }
    let mut workflow = Workflow::begin("inspect", args.options, vec![args.file.clone()])?;
    let explicit = workflow.options.explicit;
    let mut leaf = leaf_args(Some("inspect"), explicit);
    if let Some(sheet) = &args.sheet {
        flag(&mut leaf, "--sheet", sheet);
    }
    leaf.extend(["--".into(), args.file.as_os_str().into()]);
    workflow.record("inspect", child("profile", &leaf)?);
    if !args.key.is_empty() && workflow.control.state == State::Clean {
        let generated = (args.key.len() > 1)
            .then(|| composite(&args.file, &args.key, args.sheet.as_deref()))
            .transpose()?;
        let profile = generated.as_ref().map(|item| item.frozen.as_path());
        workflow.record(
            "key",
            compare(
                "shape",
                [&args.file; 2],
                &args.key,
                profile,
                args.sheet.as_deref(),
                false,
                explicit,
            )?,
        );
    }
    workflow.complete()
}

pub fn check(args: Check) -> Result<i32> {
    let mut inputs = vec![args.file.clone()];
    inputs.extend(
        args.rules
            .iter()
            .chain(args.coverage.iter())
            .chain(args.lock.iter())
            .cloned(),
    );
    let mut workflow = Workflow::begin("check", args.options, inputs)?;
    if let Some(rules) = &args.rules {
        let temp = tempfile::tempdir()?;
        let compiled = temp.path().join("compiled.json");
        let rule_bytes = fs::read(rules)?;
        let existing = serde_json::from_slice::<Value>(&rule_bytes)
            .ok()
            .filter(|body| body["version"] == "verify.constraint.v1");
        let (rules, document) = if let Some(body) = existing {
            (rules.as_path(), body)
        } else {
            let compile = child(
                "verify",
                &[
                    "compile".into(),
                    "--json".into(),
                    "--".into(),
                    rules.as_os_str().into(),
                ],
            )?;
            if compile.code != 0 {
                workflow.record("compile", compile);
                return workflow.complete();
            }
            control::write_once(&compiled, &serde_json::to_vec(&compile.body)?, false)?;
            (compiled.as_path(), compile.body)
        };
        let bindings = document["bindings"]
            .as_array()
            .ok_or_else(|| usage("Verify rules need a named relation binding"))?;
        let [binding] = bindings.as_slice() else {
            return Err(usage("Check expects rules for exactly one relation"));
        };
        let name = binding["name"]
            .as_str()
            .ok_or_else(|| usage("Verify binding has no name"))?;
        let mut leaf = leaf_args(Some("run"), workflow.options.explicit);
        flag(
            &mut leaf,
            "--bind",
            Binding {
                name: name.into(),
                path: args.file.clone(),
            }
            .arg(),
        );
        for lock in &args.lock {
            flag(&mut leaf, "--lock", lock);
        }
        leaf.extend(["--".into(), rules.as_os_str().into()]);
        workflow.record("verify", child("verify", &leaf)?);
    }
    if let Some(spec) = args.coverage {
        let mut leaf = leaf_args(None, false);
        flag(&mut leaf, "--spec", spec);
        for lock in &args.lock {
            flag(&mut leaf, "--lock", lock);
        }
        leaf.extend(["--".into(), args.file.into()]);
        workflow.record("coverage", child("coverage", &leaf)?);
    }
    workflow.complete()
}

pub fn ground(args: Ground) -> Result<i32> {
    let mut inputs = vec![args.claims.clone()];
    inputs.extend(args.bind.iter().map(|binding| binding.path.clone()));
    inputs.extend(args.lock.iter().cloned());
    let mut workflow = Workflow::begin("ground", args.options, inputs)?;
    let generated = args
        .lock
        .is_empty()
        .then(|| lock_sources(&args.bind))
        .transpose()?;
    let mut leaf = leaf_args(Some("ground"), workflow.options.explicit);
    for binding in &args.bind {
        flag(&mut leaf, "--bind", binding.arg());
    }
    for lock in &args.lock {
        flag(&mut leaf, "--lock", lock);
    }
    if let Some((_, locks)) = &generated {
        for lock in locks {
            flag(&mut leaf, "--lock", lock);
        }
        workflow
            .control
            .answer
            .insert("source_lock".into(), json!("created_for_this_run"));
    }
    leaf.extend(["--".into(), args.claims.into()]);
    workflow.record("ground", child("verify", &leaf)?);
    workflow.complete()
}

fn lock_sources(bindings: &[Binding]) -> Result<(tempfile::TempDir, Vec<PathBuf>)> {
    let dir = tempfile::tempdir()?;
    let mut locks = Vec::new();
    for (index, binding) in bindings.iter().enumerate() {
        let path = std::path::absolute(&binding.path)?;
        let id = format!("source-{index}");
        let manifest = dir.path().join(format!("{id}.jsonl"));
        let pinned = dir.path().join(format!("{id}.lock.json"));
        let record = json!({
            "version": "hash.v0", "path": path,
            "bytes_hash": control::file_digest(&path)?, "size": fs::metadata(&path)?.len()
        });
        control::write_once(&manifest, &serde_json::to_vec(&record)?, false)?;
        let mut args = leaf_args(None, false);
        flag(&mut args, "--dataset-id", &id);
        args.extend(["--".into(), manifest.into()]);
        let lock = child("lock", &args)?;
        if lock.code != 0 {
            return Err(Fault(
                "E_LOCK",
                "Could not lock a declared source document".into(),
            ));
        }
        control::write_once(&pinned, &serde_json::to_vec(&lock.body)?, false)?;
        locks.push(pinned);
    }
    Ok((dir, locks))
}

impl Chart {
    pub fn machine(&self) -> bool {
        match self {
            Self::Render { args, .. } | Self::Audit { args, .. } | Self::Verify { args, .. } => {
                args.options.output.json
            }
        }
    }

    pub fn run(self) -> Result<i32> {
        let (mode, positional, spec, args) = match self {
            Self::Render { spec, args } => ("render", Some(spec), None, args),
            Self::Audit {
                artifact,
                spec,
                args,
            } => ("audit", Some(artifact), spec, args),
            Self::Verify { spec, args } => ("verify", None, spec, args),
        };
        let mut inputs: Vec<_> = positional
            .iter()
            .chain(spec.iter())
            .chain(args.data.iter())
            .chain(args.lock.iter())
            .chain(args.assess.iter())
            .cloned()
            .collect();
        if mode != "render" {
            inputs.extend(args.svg.iter().chain(args.png.iter()).cloned());
        }
        let mut leaf = leaf_args(Some(mode), false);
        for (name, path) in [
            ("--spec", &spec),
            ("--data", &args.data),
            ("--svg", &args.svg),
            ("--png", &args.png),
            ("--assess", &args.assess),
        ] {
            if let Some(path) = path {
                flag(&mut leaf, name, path);
            }
        }
        for lock in &args.lock {
            flag(&mut leaf, "--lock", lock);
        }
        if let Some(path) = positional {
            leaf.extend(["--".into(), path.into()]);
        }
        let mut workflow = Workflow::begin("chart", args.options, inputs)?;
        if workflow.options.explicit {
            return Err(usage(
                "Chart reports expose audit metrics and artifact references",
            ));
        }
        let result = child("chart", &leaf)?;
        if mode == "render" && result.code == 0 {
            let mut refs = BTreeMap::new();
            for (kind, path) in [("svg", args.svg), ("png", args.png)] {
                if let Some(path) = path {
                    refs.insert(kind, control::file_digest(&path)?);
                }
            }
            workflow.control.refs.artifacts.extend(
                refs.iter()
                    .map(|(name, hash)| (format!("chart:{name}"), hash.clone())),
            );
            workflow
                .control
                .answer
                .insert("artifacts".into(), json!(refs));
        }
        workflow.record("chart", result);
        workflow.complete()
    }
}

fn inquiry(report: &Control, inputs: &BTreeMap<String, Blake3Hash>) -> Result<Vec<u8>> {
    if inputs.is_empty() {
        return Err(usage(
            "An inquiry requires at least one local input artifact",
        ));
    }
    let operation = report.answer["workflow"]
        .as_str()
        .ok_or_else(|| usage("Missing workflow identity"))?;
    let manifest = control::digest(&serde_json::to_vec(inputs)?);
    let subject = manifest.as_str().replace("blake3:", "artifact://blake3/");
    let as_of = time::OffsetDateTime::now_utc().date().to_string();
    let inquiry = Inquiry {
        schema: InquirySchema::V0,
        budget: Budget {
            bytes: 0,
            cost_units: 0,
            human_reviews: 0,
            model_tokens: 0,
            source_calls: 0,
        },
        completion: Completion {
            acceptable_unknowns: vec!["local_evidence_unavailable".into()],
            allow_operational_unknowns: false,
            require_every_subject_accounted: true,
        },
        identity_target: IdentityTarget {
            allow_new_key_families: false,
            anchor_families: vec!["content_digest".into()],
            entity_grains: vec!["local_artifact".into()],
            key_families: vec!["blake3".into()],
            optimization: "verify_local_evidence".into(),
            temporal: "pinned_input_bytes".into(),
        },
        lenses: Lenses {
            policy: "local_metadata_only".into(),
            profile: "cmdrvl".into(),
            registry: manifest.to_string(),
        },
        output: InquiryOutput {
            disclosure: Disclosure::Public,
            kind: "redacted_workflow_verdict".into(),
        },
        question: Question {
            as_of: DateWindow {
                from: as_of.clone(),
                to: as_of,
            },
            predicate: format!("cmdrvl_{operation}"),
            subject,
        },
        requested_authority: RequestedAuthority {
            connectors: vec![ConnectorAuthority {
                operations: vec!["read_local_artifact_metadata".into()],
                provider: "local_artifact".into(),
            }],
            model_context: ModelContext::MetadataOnly,
            mutations: Vec::new(),
        },
        source_policy: SourcePolicy {
            classes_allowed: vec!["local_artifact".into()],
            disclosure_ceiling: Disclosure::Public,
        },
        universe: Universe {
            grain: "local_artifact".into(),
            placeholder_identifiers: Vec::new(),
            rule: "pinned_local_manifest".into(),
        },
    };
    Ok(serde_json::to_vec(&serde_json::to_value(inquiry)?)?)
}
