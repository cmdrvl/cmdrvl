#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    process::{self, Command},
};

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use spine_rules::{
    contract::OperatorContract,
    doctor::{DOCTOR_SCHEMA_VERSION, DOCTOR_V1_SCHEMA, DoctorMode, Finding, Severity},
};

const OPERATOR: &str = include_str!("../operator.json");
const GUIDE: &str = "Run cmdrvl capabilities --json for the operator contract and cmdrvl --robot-triage for setup guidance. Run cmdrvl diff OLD NEW --json for a redacted comparison. A tabular diff runs shape before rvl; a document diff runs redline. The wrapper disables witness recording for diff. Exit 0 is positive, 1 is a domain result such as an incompatible shape or a change, and 2 is a refusal. Plugins define their own output and exit behavior.";

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
struct Cli {
    #[arg(long, conflicts_with_all = ["schema", "robot_triage"])]
    describe: bool,
    #[arg(long, conflicts_with = "robot_triage")]
    schema: bool,
    #[arg(long)]
    robot_triage: bool,
    #[command(subcommand)]
    command: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    /// Print the embedded operator contract.
    Capabilities {
        #[arg(long)]
        json: bool,
    },
    /// Check the wrapper and find the tools needed by diff.
    Doctor {
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        mode: Option<Doctor>,
    },
    /// Read operating notes for agents.
    RobotDocs {
        #[command(subcommand)]
        mode: Docs,
    },
    /// Compare two tables or two documents.
    Diff(Diff),
    #[command(external_subcommand)]
    External(Vec<OsString>),
}

#[derive(Subcommand)]
enum Doctor {
    Health,
    Capabilities,
    Triage,
    RobotDocs,
}

#[derive(Subcommand)]
enum Docs {
    Guide,
}

#[derive(Args)]
struct Diff {
    old: PathBuf,
    new: PathBuf,
    /// Align tabular rows by one column.
    #[arg(long)]
    key: Option<OsString>,
    /// Apply a tabular profile.
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Include non-numeric change summaries for tables.
    #[arg(long)]
    non_numeric: bool,
    #[arg(long)]
    json: bool,
}

fn main() {
    let code = match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(error) => {
            eprintln!("E_IO: {error}");
            2
        }
    };
    process::exit(code);
}

fn emit(bytes: &str) -> io::Result<i32> {
    io::stdout().lock().write_all(bytes.as_bytes())?;
    Ok(0)
}

fn refuse(code: &str, message: &str, machine: bool) -> io::Result<i32> {
    if machine {
        emit(&format!(
            "{}\n",
            json!({"version": "cmdrvl.refusal.v1", "refusal": {"code": code, "message": message}})
        ))?;
    } else {
        writeln!(io::stderr().lock(), "{code}: {message}")?;
    }
    Ok(2)
}

fn run(cli: Cli) -> io::Result<i32> {
    if cli.describe {
        return emit(OPERATOR);
    }
    if cli.schema {
        return emit(DOCTOR_V1_SCHEMA);
    }
    if cli.robot_triage {
        return doctor(DoctorMode::Triage, true);
    }
    match cli.command {
        Some(Action::Capabilities { .. }) => emit(OPERATOR),
        Some(Action::RobotDocs { .. })
        | Some(Action::Doctor {
            mode: Some(Doctor::RobotDocs),
            ..
        }) => emit(&format!("{GUIDE}\n")),
        Some(Action::Doctor { mode, json }) => {
            let mode = match mode {
                Some(Doctor::Capabilities) => DoctorMode::Capabilities,
                Some(Doctor::Triage) => DoctorMode::Triage,
                _ => DoctorMode::Health,
            };
            doctor(mode, json)
        }
        Some(Action::Diff(args)) => diff(args),
        Some(Action::External(args)) => plugin(&args),
        None => Ok(2),
    }
}

fn doctor(mode: DoctorMode, machine: bool) -> io::Result<i32> {
    let contract = OperatorContract::parse(OPERATOR).map_err(io::Error::other)?;
    let mut findings = Vec::new();
    if !contract.validate().is_empty() || contract.tool_version != env!("CARGO_PKG_VERSION") {
        findings.push(Finding {
            id: "operator-contract".into(),
            severity: Severity::Error,
            message: "The embedded operator contract failed validation".into(),
            fix: Some("Reinstall cmdrvl from a published release".into()),
        });
    }
    for tool in ["shape", "rvl", "redline"] {
        let present = which::which(tool).is_ok();
        findings.push(Finding {
            id: tool.into(),
            severity: if present {
                Severity::Info
            } else {
                Severity::Warning
            },
            message: if present {
                "Found on PATH".into()
            } else {
                "Missing from PATH".into()
            },
            fix: (!present).then(|| format!("brew install cmdrvl/tap/{tool}")),
        });
    }
    let healthy = !findings
        .iter()
        .any(|finding| finding.severity == Severity::Error);
    if machine || mode != DoctorMode::Health {
        let mut report = json!({
            "schema_version": DOCTOR_SCHEMA_VERSION,
            "mode": mode,
            "tool": "cmdrvl",
            "tool_version": env!("CARGO_PKG_VERSION"),
            "healthy": healthy,
            "findings": findings
        });
        match mode {
            DoctorMode::Capabilities => report["contract"] = serde_json::from_str(OPERATOR)?,
            DoctorMode::Triage => {
                report["next_actions"] = json!(
                    findings
                        .iter()
                        .filter_map(|f| f.fix.as_deref())
                        .collect::<Vec<_>>()
                );
            }
            DoctorMode::Health => {}
        }
        emit(&format!("{report}\n"))?;
    } else {
        let mut out = io::stdout().lock();
        for finding in findings {
            writeln!(out, "{}: {}", finding.id, finding.message)?;
            if let Some(fix) = finding.fix {
                writeln!(out, "  {fix}")?;
            }
        }
    }
    Ok(i32::from(!healthy))
}

#[derive(PartialEq, Eq)]
enum Input {
    Table,
    Document,
}

fn input_kind(path: &std::path::Path) -> Option<Input> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "csv" | "tsv" | "jsonl" | "ndjson" | "parquet" | "xlsx" | "xls" => Some(Input::Table),
        "html" | "htm" | "txt" | "md" | "markdown" => Some(Input::Document),
        _ => None,
    }
}

fn diff(args: Diff) -> io::Result<i32> {
    let tools: &[&str] = match (input_kind(&args.old), input_kind(&args.new)) {
        (Some(Input::Table), Some(Input::Table)) => &["shape", "rvl"],
        (Some(Input::Document), Some(Input::Document)) => {
            if args.key.is_some() || args.profile.is_some() || args.non_numeric {
                return refuse(
                    "E_USAGE",
                    "Table options require two tabular inputs",
                    args.json,
                );
            }
            &["redline"]
        }
        _ => {
            return refuse(
                "E_FORMAT",
                "Use two supported tables or two supported documents",
                args.json,
            );
        }
    };

    for &tool in tools {
        let Ok(path) = which::which(tool) else {
            return refuse(
                "E_TOOL_MISSING",
                &format!("Install {tool}: brew install cmdrvl/tap/{tool}"),
                args.json,
            );
        };
        let mut command = Command::new(path);
        command.arg("--no-witness");
        if args.json {
            command.arg("--json");
        }
        if let Some(key) = &args.key {
            command.arg("--key").arg(key);
        }
        if let Some(profile) = &args.profile {
            command.arg("--profile").arg(profile);
        }
        if args.non_numeric && tool == "rvl" {
            command.arg("--non-numeric");
        }
        command.arg("--").arg(&args.old).arg(&args.new);

        // Only a clean shape gate permits rvl. Forward the gate's result when it stops the diff.
        let hide_success = tool == "shape";
        let result = if hide_success {
            command.output().and_then(|out| {
                io::stderr().lock().write_all(&out.stderr)?;
                if !out.status.success() {
                    io::stdout().lock().write_all(&out.stdout)?;
                }
                Ok(out.status)
            })
        } else {
            command.status()
        };
        match result {
            Ok(status) => {
                let code = process_exit_code(status);
                if code != 0 || !hide_success {
                    return Ok(code);
                }
            }
            Err(error) => {
                return refuse(
                    "E_TOOL_EXEC",
                    &format!("Could not run {tool}: {error}"),
                    args.json,
                );
            }
        }
    }
    Ok(0)
}

fn process_exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(2)
}

fn plugin(args: &[OsString]) -> io::Result<i32> {
    let Some((name, tail)) = args.split_first() else {
        return refuse("E_PLUGIN_NAME", "Missing external subcommand name", false);
    };
    let name = name.to_str().filter(|name| {
        name.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    let Some(name) = name else {
        return refuse("E_PLUGIN_NAME", "Invalid external subcommand name", false);
    };
    let Ok(path) = which::which(format!("cmdrvl-{name}")) else {
        return refuse(
            "E_PLUGIN_NOT_FOUND",
            &format!("No cmdrvl-{name} executable on PATH"),
            false,
        );
    };
    match Command::new(path).args(tail).status() {
        Ok(status) => Ok(process_exit_code(status)),
        Err(error) => refuse(
            "E_TOOL_EXEC",
            &format!("Could not run cmdrvl-{name}: {error}"),
            false,
        ),
    }
}
