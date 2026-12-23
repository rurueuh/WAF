use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Mode, Phase, Program, RequestView};

#[derive(Parser)]
#[command(
    name = "waf",
    version,
    about = "WAF engine: rule compiler and offline scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Check(CheckArgs),
    Scan(ScanArgs),
}

#[derive(Parser)]
struct CheckArgs {
    #[arg(help = "rule files or directories; the embedded rule set when none is given")]
    rules: Vec<PathBuf>,
    #[arg(long)]
    dump: bool,
    #[arg(long, value_delimiter = ',')]
    disable: Vec<u32>,
    #[arg(long = "except", value_name = "RULE_ID=/path", value_parser = parse_exception)]
    exceptions: Vec<waf_dsl::PathException>,
}

#[derive(Parser)]
struct ScanArgs {
    #[arg(help = "rule files or directories; the embedded rule set when none is given")]
    rules: Vec<PathBuf>,
    #[arg(long, default_value = "GET")]
    method: String,
    #[arg(long, default_value = "/")]
    uri: String,
    #[arg(long)]
    body: Option<String>,
    #[arg(long = "header", value_name = "NAME:VALUE")]
    headers: Vec<String>,
    #[arg(long)]
    monitor: bool,
    #[arg(long)]
    threshold: Option<u8>,
    #[arg(long)]
    anomaly: Option<i32>,
    #[arg(long, value_delimiter = ',')]
    disable: Vec<u32>,
    #[arg(long = "except", value_name = "RULE_ID=/path", value_parser = parse_exception)]
    exceptions: Vec<waf_dsl::PathException>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Check(args) => cmd_check(args),
        Command::Scan(args) => cmd_scan(args),
    }
}

fn load_source(paths: &[PathBuf]) -> Result<String> {
    if paths.is_empty() {
        return Ok(waf_rules::source());
    }
    let mut combined = String::new();
    for path in paths {
        append_source(path, &mut combined)?;
    }
    if combined.trim().is_empty() {
        anyhow::bail!("no rules loaded");
    }
    Ok(combined)
}

fn append_source(path: &Path, combined: &mut String) -> Result<()> {
    if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("reading rules directory {}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "waf").unwrap_or(false))
            .collect();
        files.sort();
        for file in files {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading rules file {}", file.display()))?;
            combined.push_str(&text);
            combined.push('\n');
        }
        return Ok(());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading rules file {}", path.display()))?;
    combined.push_str(&text);
    combined.push('\n');
    Ok(())
}

fn compile(
    source: &str,
    threshold: Option<u8>,
    disabled: &[u32],
    exceptions: &[waf_dsl::PathException],
) -> Result<Program> {
    let threshold = threshold.unwrap_or(waf_core::waf_parsers::DEFAULT_THRESHOLD) as i64;
    waf_dsl::compile_str_with_exceptions(source, threshold, disabled, exceptions)
        .context("compiling ruleset")
}

fn parse_exception(spec: &str) -> Result<waf_dsl::PathException, String> {
    waf_dsl::PathException::parse(spec).map_err(|e| e.to_string())
}

fn cmd_check(args: CheckArgs) -> Result<()> {
    let source = load_source(&args.rules)?;
    let program = compile(&source, None, &args.disable, &args.exceptions)?;
    println!(
        "ok: {} rules, {} instructions, {} constants, {} regexes, {} pattern-sets, max stack {}",
        program.rules.len(),
        program.code.len(),
        program.consts.len(),
        program.regexes.len(),
        program.sets.len(),
        program.max_stack,
    );
    if args.dump {
        dump(&program);
    }
    Ok(())
}

fn cmd_scan(args: ScanArgs) -> Result<()> {
    let source = load_source(&args.rules)?;
    let program = compile(&source, args.threshold, &args.disable, &args.exceptions)?;
    let config = build_config(args.monitor, args.threshold, args.anomaly);

    let mut builder = RequestView::builder()
        .method(Bytes::from(args.method.into_bytes()))
        .target(Bytes::from(args.uri.into_bytes()));
    for header in &args.headers {
        let (name, value) = header
            .split_once(':')
            .with_context(|| format!("invalid --header '{header}', expected NAME:VALUE"))?;
        builder = builder.header(
            Bytes::copy_from_slice(name.trim().as_bytes()),
            Bytes::copy_from_slice(value.trim().as_bytes()),
        );
    }
    if let Some(body) = args.body {
        builder = builder.body(Bytes::from(body.into_bytes()));
    }

    let ctx = ExecutionContext::new(builder.build(), config);
    let verdict = program.evaluate(&ctx);

    println!("decision: {:?}", verdict.decision);
    println!("anomaly_score: {}", verdict.anomaly_score);
    if verdict.hits.is_empty() {
        println!("hits: none");
    } else {
        println!("hits:");
        for hit in &verdict.hits {
            let meta = program
                .rules
                .iter()
                .find(|r| r.id == hit.rule_id)
                .map(|r| r.name.as_str())
                .unwrap_or("?");
            println!(
                "  - id={} name={} action={:?} severity={:?} score={}",
                hit.rule_id, meta, hit.action, hit.severity, hit.score
            );
        }
    }

    if verdict.decision != Decision::Allow {
        std::process::exit(1);
    }
    Ok(())
}

fn build_config(monitor: bool, threshold: Option<u8>, anomaly: Option<i32>) -> EngineConfig {
    let mut config = EngineConfig::default();
    if monitor {
        config.mode = Mode::Monitor;
    }
    if let Some(t) = threshold {
        config.detector_threshold = t;
    }
    if let Some(a) = anomaly {
        config.anomaly_block_threshold = a;
    }
    config
}

fn dump(program: &Program) {
    for phase in Phase::ALL {
        let (start, end) = program.phase_ranges[phase.index()];
        println!("; ---- phase {} [{}..{}] ----", phase.name(), start, end);
        for pc in start..end {
            println!("  {:>5}  {:?}", pc, program.code[pc as usize]);
        }
    }
    println!("; ---- rules ----");
    for rule in &program.rules {
        println!(
            ";  id={} name={:?} phase={} severity={:?} action={:?} score={}",
            rule.id,
            rule.name,
            rule.phase.name(),
            rule.severity,
            rule.action,
            rule.score
        );
    }
}
