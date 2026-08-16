use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Mode, Phase, Program, RequestView};

#[derive(Parser)]
#[command(
    name = "waf",
    version,
    about = "WAF engine: compiler, scanner and L7 proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Check(CheckArgs),
    Scan(ScanArgs),
    Serve(ServeArgs),
}

#[derive(Parser)]
struct CheckArgs {
    rules: PathBuf,
    #[arg(long)]
    dump: bool,
}

#[derive(Parser)]
struct ScanArgs {
    rules: PathBuf,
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
}

#[derive(Parser)]
struct ServeArgs {
    rules: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    #[arg(long)]
    upstream: String,
    #[arg(long)]
    monitor: bool,
    #[arg(long)]
    threshold: Option<u8>,
    #[arg(long)]
    anomaly: Option<i32>,
    #[arg(long)]
    max_body: Option<usize>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Check(args) => cmd_check(args),
        Command::Scan(args) => cmd_scan(args),
        Command::Serve(args) => cmd_serve(args),
    }
}

fn load_program(path: &PathBuf) -> Result<Program> {
    let source = if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("reading rules directory {}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "waf").unwrap_or(false))
            .collect();
        files.sort();
        if files.is_empty() {
            anyhow::bail!("no .waf files found in {}", path.display());
        }
        let mut combined = String::new();
        for file in files {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading rules file {}", file.display()))?;
            combined.push_str(&text);
            combined.push('\n');
        }
        combined
    } else {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading rules file {}", path.display()))?
    };
    let program = waf_dsl::compile_str(&source).context("compiling ruleset")?;
    Ok(program)
}

fn cmd_check(args: CheckArgs) -> Result<()> {
    let program = load_program(&args.rules)?;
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
    let program = load_program(&args.rules)?;
    let config = build_config(args.monitor, args.threshold, args.anomaly, None);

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

fn cmd_serve(args: ServeArgs) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let program = load_program(&args.rules)?;
    let config = build_config(args.monitor, args.threshold, args.anomaly, args.max_body);
    let addr = args
        .listen
        .parse()
        .with_context(|| format!("invalid listen address '{}'", args.listen))?;

    let engine = waf_proxy::WafEngine::new(program, config, args.upstream);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    runtime
        .block_on(waf_proxy::serve(addr, engine))
        .context("serving")?;
    Ok(())
}

fn build_config(
    monitor: bool,
    threshold: Option<u8>,
    anomaly: Option<i32>,
    max_body: Option<usize>,
) -> EngineConfig {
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
    if let Some(m) = max_body {
        config.max_body_inspect = m;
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
