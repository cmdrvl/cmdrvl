#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    process::{self, Command},
};

use clap::{Parser, Subcommand};
use serde_json::json;
use spine_rules::{
    contract::OperatorContract,
    doctor::{DOCTOR_SCHEMA_VERSION, DOCTOR_V1_SCHEMA, DoctorMode, Finding, Severity},
};

mod control;
mod orient;
mod workflows;

const OPERATOR: &str = include_str!("../operator.json");
const GUIDE: &str = "Run cmdrvl orient --json for workspace posture and cmdrvl capabilities --json for the operator contract. Use cmdrvl inspect, cmdrvl diff, cmdrvl check, cmdrvl ground, or cmdrvl chart for local workflows. The shared control.v0 report has brief, full, frontier, and delta views. Save a reference with --checkpoint and reload it with cmdrvl handoff load REF --json. Exit 0 is positive, 1 is a domain-negative result, and 2 is a refusal. Extensions define their own output and exit behavior.";

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
struct Cli {
    #[arg(long, conflicts_with_all = ["schema", "control_schema", "robot_triage"])]
    describe: bool,
    #[arg(long, conflicts_with_all = ["control_schema", "robot_triage"])]
    schema: bool,
    /// Print the shared control and handoff JSON Schema.
    #[arg(long, conflicts_with = "robot_triage")]
    control_schema: bool,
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
    /// Check the wrapper and find the spine tools.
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
    /// Summarize the live boundary, available tools, and active workspace.
    Orient {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Allow full orientation to ask installed extensions for their contracts.
        #[arg(long)]
        probe_plugins: bool,
        #[command(flatten)]
        output: control::Output,
    },
    /// Load a saved checkpoint and verify its input hashes.
    Handoff {
        #[command(subcommand)]
        action: Handoff,
    },
    /// Inspect table structure.
    Inspect(workflows::Inspect),
    /// Compare two tables or two documents.
    Diff(workflows::Diff),
    /// Evaluate verify rules and coverage against a table.
    Check(workflows::Check),
    /// Ground cited claims against source documents.
    Ground(workflows::Ground),
    /// Render, audit, or verify a grounded chart.
    Chart {
        #[command(subcommand)]
        action: workflows::Chart,
    },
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

#[derive(Subcommand)]
enum Handoff {
    Load {
        reference: String,
        #[command(flatten)]
        output: control::Output,
    },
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
    if cli.control_schema {
        return emit(evidence_protocol::v0::control::JSON_SCHEMA);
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
        Some(Action::Orient {
            workspace,
            probe_plugins,
            output,
        }) => {
            let machine = output.json;
            render_result(orient::orient(output, &workspace, probe_plugins), machine)
        }
        Some(Action::Handoff {
            action: Handoff::Load { reference, output },
        }) => {
            let machine = output.json;
            render_result(control::load(&reference, output), machine)
        }
        Some(Action::Inspect(args)) => {
            let machine = args.options.output.json;
            render_result(workflows::inspect(args), machine)
        }
        Some(Action::Diff(args)) => {
            let machine = args.options.output.json;
            render_result(workflows::diff(args), machine)
        }
        Some(Action::Check(args)) => {
            let machine = args.options.output.json;
            render_result(workflows::check(args), machine)
        }
        Some(Action::Ground(args)) => {
            let machine = args.options.output.json;
            render_result(workflows::ground(args), machine)
        }
        Some(Action::Chart { action }) => {
            let machine = action.machine();
            render_result(action.run(), machine)
        }
        Some(Action::External(args)) => plugin(&args),
        None => Ok(2),
    }
}

fn render_result(result: control::Result<i32>, machine: bool) -> io::Result<i32> {
    match result {
        Ok(code) => Ok(code),
        Err(control::Fault(code, message)) => refuse(code, &message, machine),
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
    for &(tool, formula) in orient::TOOLS {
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
            fix: (!present && !formula.is_empty())
                .then(|| format!("brew install cmdrvl/tap/{formula}")),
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
    let name = name.to_str().filter(|name| valid_plugin_name(name));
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

fn valid_plugin_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}
