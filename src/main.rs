use std::time::Duration;
use std::thread;
use std::io::{self, Write};
use clap::{Parser, Subcommand};
use sysinfo::{System, SystemExt, PidExt};

mod metrics;
mod alerts;
mod analysis;
mod display;
mod security;
mod types;
mod temp_manager;
mod config;
mod notifications;
mod daemon;
mod coolant;
mod doctor;
mod auto_coolant;
mod status;
mod watchdog;
mod webhook;
#[cfg(target_os = "macos")]
mod temperature;

use metrics::collect_system_metrics;
use types::MetricsScope;
use display::{
    display_system_info,
    display_performance_analysis,
    display_security_analysis,
    display_recommendations,
    display_temp_files,
    display_temperature_info,
    display_process_summary
};
use security::{perform_security_analysis, generate_recommendations};
use temp_manager::{delete_temp_files, TempFileAge};
use humansize::{format_size, BINARY};

#[derive(Parser)]
#[command(name = "system-monitor", version, about = "A lightweight cross-platform system monitoring tool with desktop notifications")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(long, global = true)]
    config: Option<std::path::PathBuf>,

    #[arg(long, global = true)]
    no_notify: bool,

    #[arg(long, global = true)]
    interval: Option<u64>,
}

#[derive(Subcommand)]
enum Commands {
    Monitor,
    Daemon,
    ShowTempFiles,
    CleanTemp,
    Config,
    Status(StatusFlags),
    Doctor(DoctorFlags),
}

#[derive(clap::Args)]
struct DoctorFlags {
    #[arg(long)]
    prompt: bool,

    #[arg(long)]
    copy: bool,
}

#[derive(clap::Args)]
#[group(multiple = false)]
struct StatusFlags {
    #[arg(long)]
    short: bool,

    #[arg(long)]
    json: bool,
}

impl From<StatusFlags> for status::StatusFormat {
    fn from(flags: StatusFlags) -> Self {
        if flags.json {
            Self::Json
        } else if flags.short {
            Self::Short
        } else {
            Self::Full
        }
    }
}

fn prompt_temp_file_age() -> Option<TempFileAge> {
    println!("\nChoose files to delete based on age:");
    println!("1. Recent files (1-2 days old)");
    println!("2. Moderately old files (3-5 days old)");
    println!("3. Old files (6+ days old)");
    println!("4. Cancel cleanup");

    print!("\nEnter your choice (1-4): ");
    io::stdout().flush().unwrap();

    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();

    match input.trim() {
        "1" => {
            println!("Deleting files 1-2 days old...");
            Some(TempFileAge::Recent)
        }
        "2" => {
            println!("Deleting files 3-5 days old...");
            Some(TempFileAge::Moderate)
        }
        "3" => {
            println!("Deleting files 6+ days old...");
            Some(TempFileAge::Old)
        }
        "4" => {
            println!("Cleanup cancelled.");
            None
        }
        _ => {
            println!("Invalid choice. Cleanup cancelled.");
            None
        }
    }
}

fn prompt_apply_coolant(temp: f32, threshold: f64) -> bool {
    println!("\nTemperature is {temp:.1}°C (over the {threshold:.1}°C threshold).");
    print!("Apply coolant by lowering priority of the top CPU processes? [y/N]: ");
    io::stdout().flush().unwrap();

    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
}

fn run_monitor(cfg: &config::Config) {
    let monitoring_duration = Duration::from_secs(cfg.monitoring.duration_secs);
    if cfg.monitoring.sample_interval_secs == 0 {
        log::warn!("monitoring.sample_interval_secs is 0; sampling every 1s instead");
    }

    let sample_interval = Duration::from_secs(cfg.monitoring.sample_interval_secs.max(1));
    let samples = (monitoring_duration.as_secs() / sample_interval.as_secs()) as usize;
    if samples == 0 {
        log::warn!(
            "monitoring.duration_secs ({}) is shorter than the {}s sample interval; \
             collecting a single sample, so trends and network throughput will be degenerate",
            monitoring_duration.as_secs(),
            sample_interval.as_secs(),
        );
    }

    let samples = samples.max(1);

    let mut sys = System::new_all();
    #[cfg(target_os = "macos")]
    sys.refresh_all();
    #[cfg(not(target_os = "macos"))]
    sys.refresh_components_list();

    println!("Collecting system metrics over {} seconds...", monitoring_duration.as_secs());
    display_process_summary(&mut sys);

    let mut metrics_history = Vec::with_capacity(samples);
    for i in 0..samples {
        let scope = if i + 1 == samples {
            MetricsScope::Summary
        } else {
            MetricsScope::Light
        };
        metrics_history.push(collect_system_metrics(&mut sys, scope));

        if i < samples - 1 {
            print!(".");
            io::stdout().flush().unwrap();
            thread::sleep(sample_interval);
        }
    }
    println!("\n");

    display_system_info(&sys);
    display_performance_analysis(&metrics_history);

    if let Some(last_metrics) = metrics_history.last() {
        display_temperature_info(last_metrics, cfg);
    }

    let security_analysis = perform_security_analysis(&sys, &metrics_history, cfg);
    display_security_analysis(&security_analysis);
    let recommendations = generate_recommendations(&metrics_history, &security_analysis, cfg);
    display_recommendations(&recommendations);

    if cfg.notifications.enabled {
        if let Some(last_metrics) = metrics_history.last() {
            let mut notifier = notifications::NotificationManager::new(cfg.notifications.cooldown_secs);
            notifier.dispatch(&alerts::threshold_alerts(last_metrics, cfg), cfg);
        }
    }

    if cfg.coolant.enabled {
        if let Some(last_metrics) = metrics_history.last() {
            let max_temp = last_metrics
                .temperature
                .hottest_celsius()
                .unwrap_or(f32::NEG_INFINITY);

            if max_temp > cfg.thresholds.temperature_celsius as f32
                && prompt_apply_coolant(max_temp, cfg.thresholds.temperature_celsius)
            {
                sys.refresh_processes();
                let fresh_processes = metrics::collect_process_metrics(&mut sys);
                let targets = coolant::select_targets(&fresh_processes, &cfg.coolant);
                if targets.is_empty() {
                    println!("No throttleable processes found — nothing to cool.");
                } else {
                    println!("\nLowering priority of:");
                    for target in &targets {
                        println!(
                            "  {} (pid {}) — {:.1}% CPU",
                            target.name,
                            target.pid.as_u32(),
                            target.cpu_usage
                        );
                    }

                    let report = coolant::apply_coolant(&targets, &cfg.coolant);
                    for cooled in &report.cooled {
                        println!("  cooled: {cooled}");
                    }
                    for error in &report.errors {
                        println!("  failed: {error}");
                    }
                }
            }
        }
    }

    println!("\nAvailable Commands:");
    println!("  system-monitor show-temp-files");
    println!("  system-monitor clean-temp");
    println!("  system-monitor daemon");
    println!("  system-monitor config");
}

fn run_show_temp_files() {
    println!("Collecting temporary file information...");
    let temp_files = metrics::collect_temp_files(MetricsScope::Full);
    display_temp_files(&temp_files);
}

fn run_clean_temp() {
    let Some(age) = prompt_temp_file_age() else {
        return;
    };

    println!("\nCleaning temporary files...");
    let stats = delete_temp_files(&temp_manager::temp_roots(), age);

    println!("\nCleanup Results:");
    println!("Files Deleted: {}", stats.files_deleted);
    println!("Space Freed: {}", format_size(stats.bytes_freed, BINARY));

    if !stats.errors.is_empty() {
        println!("\nErrors encountered:");
        for error in &stats.errors {
            println!("- {error}");
        }
        if stats.errors_omitted > 0 {
            println!("- ...and {} more", stats.errors_omitted);
        }
    }
}

fn main() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();

    let mut cfg = config::load(cli.config.as_deref());
    if cli.no_notify {
        cfg.notifications.enabled = false;
    }
    if let Some(interval) = cli.interval {
        cfg.daemon.check_interval_secs = interval;
    }

    let command = cli.command.unwrap_or(Commands::Monitor);

    match &command {
        Commands::Monitor
        | Commands::Daemon
        | Commands::ShowTempFiles
        | Commands::CleanTemp
        | Commands::Config => {
            println!("Advanced System Performance Monitor v{} Starting...\n", env!("CARGO_PKG_VERSION"));
        }
        Commands::Status(_) | Commands::Doctor(_) => {}
    }

    match command {
        Commands::Monitor => run_monitor(&cfg),
        Commands::Daemon => daemon::run_daemon(&cfg),
        Commands::ShowTempFiles => run_show_temp_files(),
        Commands::CleanTemp => run_clean_temp(),
        Commands::Config => config::display_config(&cfg),
        Commands::Status(flags) => {
            let (_, metrics) = metrics::sample_once(MetricsScope::Light);
            let snapshot = status::StatusSnapshot::capture(&metrics, &cfg);
            println!("{}", snapshot.render(flags.into()));
        }
        Commands::Doctor(flags) => {
            let format = if flags.prompt {
                doctor::DoctorFormat::Prompt
            } else {
                doctor::DoctorFormat::Report
            };
            let destination = if flags.copy {
                doctor::Destination::StdoutAndClipboard
            } else {
                doctor::Destination::Stdout
            };
            doctor::run(&cfg, format, destination);
        }
    }
}
