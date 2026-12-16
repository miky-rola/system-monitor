use std::io::Write;
use std::process::{Command, Stdio};
use humansize::{format_size, BINARY};
use sysinfo::{PidExt, SystemExt};
use crate::config::Config;
use crate::coolant::is_protected;
use crate::metrics::sample_once;
use crate::security::{generate_recommendations, perform_security_analysis};
use crate::status::{optional_reading, Health, ProcessSummary, StatusSnapshot};
use crate::types::{MetricsScope, ProcessMetrics, SecurityAnalysis, SystemMetrics};

const LISTED_PROCESSES: usize = 5;
const LISTED_SENSORS: usize = 5;
const BUSY_PROCESS_CPU_PERCENT: f32 = 50.0;
const LARGE_TEMP_FILES_BYTES: u64 = 1024 * 1024 * 1024;
const PROMPT_PREAMBLE: &str = "I'm troubleshooting a computer that feels slow, hot or short on memory. \
Below is a diagnostic snapshot from system-monitor. Tell me the most likely cause, what to check next, \
and which of the suggested commands are safe to run.";

#[cfg(target_os = "macos")]
const CLIPBOARD_COMMANDS: &[&[&str]] = &[&["pbcopy"]];
#[cfg(windows)]
const CLIPBOARD_COMMANDS: &[&[&str]] = &[&["clip"]];
#[cfg(all(unix, not(target_os = "macos")))]
const CLIPBOARD_COMMANDS: &[&[&str]] = &[
    &["wl-copy"],
    &["xclip", "-selection", "clipboard"],
    &["xsel", "--clipboard", "--input"],
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DoctorFormat {
    Report,
    Prompt,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Destination {
    Stdout,
    StdoutAndClipboard,
}

#[derive(Debug, PartialEq)]
pub struct SystemSummary {
    pub host: String,
    pub os: String,
    pub kernel: String,
    pub cpu_cores: usize,
    pub memory_bytes: u64,
}

#[derive(Debug, PartialEq)]
pub struct SuggestedCommand {
    pub command: String,
    pub purpose: String,
}

#[derive(Debug, PartialEq)]
pub struct DoctorReport {
    pub system: SystemSummary,
    pub status: StatusSnapshot,
    pub findings: Vec<String>,
    pub top_memory: Vec<ProcessSummary>,
    pub sensors: Vec<(String, f64)>,
    pub temperature_threshold: f64,
    pub temp_file_bytes: u64,
    pub temp_file_count: usize,
    pub recommendations: Vec<String>,
    pub commands: Vec<SuggestedCommand>,
}

impl DoctorReport {
    pub fn build(
        system: SystemSummary,
        metrics: &SystemMetrics,
        analysis: &SecurityAnalysis,
        recommendations: &[String],
        config: &Config,
    ) -> Self {
        let status = StatusSnapshot::capture(metrics, config);

        let mut findings: Vec<String> = status
            .alerts
            .iter()
            .map(|alert| format!("{}: {}", alert.title, alert.message))
            .collect();
        findings.extend(analysis.swap_pressure.iter().cloned());
        findings.extend(analysis.unusual_network_activity.iter().cloned());
        findings.extend(analysis.zombie_processes.iter().map(|zombie| format!("Zombie process: {zombie}")));
        findings.extend(analysis.high_resource_usage.iter().map(|heavy| format!("Heavy process: {heavy}")));

        let mut by_memory: Vec<&ProcessMetrics> = metrics
            .process_metrics
            .iter()
            .filter(|process| process.pid.as_u32() != std::process::id())
            .collect();
        by_memory.sort_by_key(|process| std::cmp::Reverse(process.memory_usage));

        let mut sensors: Vec<(String, f64)> = metrics
            .temperature
            .components
            .iter()
            .map(|(label, reading)| (label.clone(), f64::from(reading.celsius)))
            .collect();
        sensors.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        sensors.truncate(LISTED_SENSORS);

        let alerting = |kind: &str| status.alerts.iter().any(|alert| alert.kind == kind);
        let stoppable = || metrics.process_metrics.iter().filter(|process| !is_protected(process));
        let mut commands = Vec::new();

        let busiest = stoppable()
            .max_by(|a, b| a.cpu_usage.total_cmp(&b.cpu_usage))
            .filter(|process| process.cpu_usage >= BUSY_PROCESS_CPU_PERCENT);
        if let Some(process) = busiest {
            let pid = process.pid.as_u32();
            #[cfg(unix)]
            let command = format!("renice {} -p {pid}", config.coolant.nice_level.clamp(0, 19));
            #[cfg(windows)]
            let command = format!("(Get-Process -Id {pid}).PriorityClass = 'Idle'");

            commands.push(SuggestedCommand {
                command,
                purpose: format!("lower the priority of {}", process.name),
            });
            commands.push(stop_suggestion(process));
        }

        let largest = stoppable().max_by_key(|process| process.memory_usage);
        if let Some(process) = largest.filter(|_| alerting("memory")) {
            let suggestion = stop_suggestion(process);
            if !commands.contains(&suggestion) {
                commands.push(suggestion);
            }
        }

        if alerting("temperature") {
            commands.push(SuggestedCommand {
                command: "system-monitor monitor".to_string(),
                purpose: "throttle the hottest processes interactively".to_string(),
            });
        }

        if metrics.temp_files.total_size >= LARGE_TEMP_FILES_BYTES {
            commands.push(SuggestedCommand {
                command: "system-monitor clean-temp".to_string(),
                purpose: "review and delete old temporary files".to_string(),
            });
        }

        Self {
            system,
            status,
            findings,
            top_memory: by_memory
                .into_iter()
                .take(LISTED_PROCESSES)
                .map(ProcessSummary::from)
                .collect(),
            sensors,
            temperature_threshold: config.thresholds.temperature_celsius,
            temp_file_bytes: metrics.temp_files.total_size,
            temp_file_count: metrics.temp_files.file_count,
            recommendations: recommendations
                .iter()
                .map(|recommendation| recommendation.trim_start_matches(['*', '-', ' ']).to_string())
                .collect(),
            commands,
        }
    }

    pub fn render(&self, format: DoctorFormat) -> String {
        let (preamble, heading, bullet) = match format {
            DoctorFormat::Report => ("=== System Doctor ===", "", "  "),
            DoctorFormat::Prompt => (PROMPT_PREAMBLE, "## ", "- "),
        };
        let or_none = |lines: Vec<String>| {
            if lines.is_empty() {
                vec!["none".to_string()]
            } else {
                lines
            }
        };
        let process_line = |process: &ProcessSummary| {
            format!(
                "{} (pid {}): {:.1}% CPU, {}",
                process.name,
                process.pid,
                process.cpu_percent,
                format_size(process.memory_bytes, BINARY),
            )
        };

        let mut system = match format {
            DoctorFormat::Report => vec![format!("Host: {}", self.system.host)],
            DoctorFormat::Prompt => Vec::new(),
        };
        system.extend([
            format!("OS: {}", self.system.os),
            format!("Kernel: {}", self.system.kernel),
            format!("CPU cores: {}", self.system.cpu_cores),
            format!("Memory: {}", format_size(self.system.memory_bytes, BINARY)),
        ]);

        let sections = [
            ("System", system),
            ("Vital signs", vec![
                format!("Health: {}", match self.status.health {
                    Health::Ok => "OK",
                    Health::Alert => "ALERT",
                }),
                format!("CPU: {:.1}%", self.status.cpu_percent),
                format!("Memory: {:.1}%", self.status.memory_percent),
                format!("Swap: {}", optional_reading(self.status.swap_percent, "%")),
                format!(
                    "Temperature: {} (threshold {}°C)",
                    optional_reading(self.status.temperature_celsius, "°C"),
                    self.temperature_threshold,
                ),
                format!("Fullest disk: {}", optional_reading(self.status.disk_percent, "%")),
            ]),
            ("Findings", or_none(self.findings.clone())),
            ("Top processes by CPU", or_none(self.status.top_processes.iter().map(process_line).collect())),
            ("Top processes by memory", or_none(self.top_memory.iter().map(process_line).collect())),
            ("Hottest sensors", or_none(
                self.sensors
                    .iter()
                    .map(|(label, celsius)| format!("{label}: {celsius:.1}°C"))
                    .collect(),
            )),
            ("Temporary files", vec![format!(
                "{} in {} files",
                format_size(self.temp_file_bytes, BINARY),
                self.temp_file_count,
            )]),
            ("Recommendations", or_none(self.recommendations.clone())),
            ("Suggested commands", or_none(
                self.commands
                    .iter()
                    .map(|suggested| match format {
                        DoctorFormat::Report => format!("{}  # {}", suggested.command, suggested.purpose),
                        DoctorFormat::Prompt => format!("`{}` to {}", suggested.command, suggested.purpose),
                    })
                    .collect(),
            )),
        ];

        let body: Vec<String> = sections
            .iter()
            .map(|(title, lines)| {
                let lines: Vec<String> = lines.iter().map(|line| format!("{bullet}{line}")).collect();
                format!("{heading}{title}\n{}", lines.join("\n"))
            })
            .collect();
        format!("{preamble}\n\n{}", body.join("\n\n"))
    }
}

fn stop_suggestion(process: &ProcessMetrics) -> SuggestedCommand {
    let pid = process.pid.as_u32();
    #[cfg(unix)]
    let command = format!("kill {pid}");
    #[cfg(windows)]
    let command = format!("Stop-Process -Id {pid}");

    SuggestedCommand {
        command,
        purpose: format!("stop {} (unsaved work is lost)", process.name),
    }
}

fn copy_to_clipboard(text: &str) -> Result<(), String> {
    for command in CLIPBOARD_COMMANDS {
        let spawned = Command::new(command[0])
            .args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut tool) = spawned else {
            continue;
        };

        tool.stdin
            .take()
            .expect("clipboard tool stdin is piped")
            .write_all(text.as_bytes())
            .map_err(|error| error.to_string())?;
        if tool.wait().map_err(|error| error.to_string())?.success() {
            return Ok(());
        }
    }

    Err("no clipboard tool is available".to_string())
}

pub fn run(config: &Config, format: DoctorFormat, destination: Destination) {
    let (sys, metrics) = sample_once(MetricsScope::Summary);
    let history = [metrics];
    let analysis = perform_security_analysis(&sys, &history, config);
    let recommendations = generate_recommendations(&history, &analysis, config);
    let trimmed = |value: Option<String>| value.unwrap_or_default().trim().to_string();
    let system = SystemSummary {
        host: trimmed(sys.host_name()),
        os: trimmed(sys.long_os_version()),
        kernel: trimmed(sys.kernel_version()),
        cpu_cores: sys.cpus().len(),
        memory_bytes: sys.total_memory(),
    };

    let text = DoctorReport::build(system, &history[0], &analysis, &recommendations, config).render(format);
    println!("{text}");

    match destination {
        Destination::Stdout => {}
        Destination::StdoutAndClipboard => match copy_to_clipboard(&text) {
            Ok(()) => eprintln!("Copied to the clipboard."),
            Err(reason) => eprintln!("Could not copy to the clipboard: {reason}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::StatusAlert;
    use crate::types::{DiskMetrics, TemperatureReading};

    const GIB: u64 = 1024 * 1024 * 1024;

    fn system() -> SystemSummary {
        SystemSummary {
            host: "studio".to_string(),
            os: "macOS 27.2".to_string(),
            kernel: "25.2.0".to_string(),
            cpu_cores: 10,
            memory_bytes: 16 * GIB,
        }
    }

    fn strained_metrics() -> SystemMetrics {
        let mut metrics = SystemMetrics::fixture(24.0, 85, 100);
        for (label, celsius) in [("pACC", 91.5), ("GPU", 60.0)] {
            metrics.temperature.components.insert(
                label.to_string(),
                TemperatureReading { celsius, fahrenheit: celsius * 9.0 / 5.0 + 32.0 },
            );
        }
        metrics.disk_usage.insert(
            "/".to_string(),
            DiskMetrics { total: 1000, used: 590, read_rate: 0.0, write_rate: 0.0 },
        );
        metrics.process_metrics = vec![
            ProcessMetrics::fixture("encoder", 700, 180.0, 2 * GIB),
            ProcessMetrics::fixture("browser", 701, 12.5, 6 * GIB),
            ProcessMetrics::fixture("kernel_task", 702, 250.0, 8 * GIB),
        ];
        metrics.temp_files.total_size = 3 * GIB;
        metrics.temp_files.file_count = 1200;
        metrics
    }

    fn strained_analysis() -> SecurityAnalysis {
        SecurityAnalysis {
            unusual_network_activity: Vec::new(),
            high_resource_usage: Vec::new(),
            zombie_processes: vec!["defunct (PID: 9)".to_string()],
            swap_pressure: vec!["Swap usage at 94% (13 GiB / 14 GiB)".to_string()],
        }
    }

    fn strained_report() -> DoctorReport {
        DoctorReport::build(
            system(),
            &strained_metrics(),
            &strained_analysis(),
            &[
                "* Critical: High memory usage detected - Consider closing unused applications".to_string(),
                "  - Close unused applications or add more RAM".to_string(),
            ],
            &Config::default(),
        )
    }

    fn summary(name: &str, pid: u32, cpu_percent: f64, memory_bytes: u64) -> ProcessSummary {
        ProcessSummary { name: name.to_string(), pid, cpu_percent, memory_bytes }
    }

    fn quiet_report() -> DoctorReport {
        DoctorReport::build(
            system(),
            &SystemMetrics::fixture(5.0, 30, 100),
            &SecurityAnalysis {
                unusual_network_activity: Vec::new(),
                high_resource_usage: Vec::new(),
                zombie_processes: Vec::new(),
                swap_pressure: Vec::new(),
            },
            &[],
            &Config::default(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn a_strained_system_is_diagnosed_in_full() {
        assert_eq!(
            strained_report(),
            DoctorReport {
                system: system(),
                status: StatusSnapshot {
                    schema_version: 1,
                    health: Health::Alert,
                    cpu_percent: 24.0,
                    memory_percent: 85.0,
                    swap_percent: None,
                    temperature_celsius: Some(91.5),
                    disk_percent: Some(59.0),
                    alerts: vec![
                        StatusAlert {
                            kind: "memory",
                            title: "High Memory Usage".to_string(),
                            message: "Memory at 85% (threshold: 80%)".to_string(),
                        },
                        StatusAlert {
                            kind: "temperature",
                            title: "High Temperature".to_string(),
                            message: "Temperature at 91.5°C (threshold: 80°C)".to_string(),
                        },
                    ],
                    top_processes: vec![
                        summary("kernel_task", 702, 250.0, 8 * GIB),
                        summary("encoder", 700, 180.0, 2 * GIB),
                        summary("browser", 701, 12.5, 6 * GIB),
                    ],
                },
                findings: vec![
                    "High Memory Usage: Memory at 85% (threshold: 80%)".to_string(),
                    "High Temperature: Temperature at 91.5°C (threshold: 80°C)".to_string(),
                    "Swap usage at 94% (13 GiB / 14 GiB)".to_string(),
                    "Zombie process: defunct (PID: 9)".to_string(),
                ],
                top_memory: vec![
                    summary("kernel_task", 702, 250.0, 8 * GIB),
                    summary("browser", 701, 12.5, 6 * GIB),
                    summary("encoder", 700, 180.0, 2 * GIB),
                ],
                sensors: vec![("pACC".to_string(), 91.5), ("GPU".to_string(), 60.0)],
                temperature_threshold: 80.0,
                temp_file_bytes: 3 * GIB,
                temp_file_count: 1200,
                recommendations: vec![
                    "Critical: High memory usage detected - Consider closing unused applications".to_string(),
                    "Close unused applications or add more RAM".to_string(),
                ],
                commands: vec![
                    SuggestedCommand {
                        command: "renice 15 -p 700".to_string(),
                        purpose: "lower the priority of encoder".to_string(),
                    },
                    SuggestedCommand {
                        command: "kill 700".to_string(),
                        purpose: "stop encoder (unsaved work is lost)".to_string(),
                    },
                    SuggestedCommand {
                        command: "kill 701".to_string(),
                        purpose: "stop browser (unsaved work is lost)".to_string(),
                    },
                    SuggestedCommand {
                        command: "system-monitor monitor".to_string(),
                        purpose: "throttle the hottest processes interactively".to_string(),
                    },
                    SuggestedCommand {
                        command: "system-monitor clean-temp".to_string(),
                        purpose: "review and delete old temporary files".to_string(),
                    },
                ],
            }
        );
    }

    #[test]
    fn a_quiet_system_gets_no_findings_or_commands() {
        let report = quiet_report();

        assert_eq!(
            (report.status.health, report.findings, report.commands),
            (Health::Ok, Vec::new(), Vec::new())
        );
    }

    #[test]
    fn the_sampling_process_is_left_out_of_the_memory_list() {
        let mut metrics = SystemMetrics::fixture(5.0, 30, 100);
        metrics.process_metrics = vec![
            ProcessMetrics::fixture("system-monitor", std::process::id(), 1.0, 9 * GIB),
            ProcessMetrics::fixture("node", 42, 1.0, GIB),
        ];

        let report = DoctorReport::build(system(), &metrics, &strained_analysis(), &[], &Config::default());

        assert_eq!(report.top_memory, vec![summary("node", 42, 1.0, GIB)]);
    }

    #[test]
    fn protected_processes_are_never_suggested_for_stopping() {
        let mut metrics = SystemMetrics::fixture(95.0, 95, 100);
        metrics.process_metrics = vec![
            ProcessMetrics::fixture("kernel_task", 702, 400.0, 8 * GIB),
            ProcessMetrics::fixture("WindowServer", 703, 300.0, 4 * GIB),
        ];

        let report = DoctorReport::build(system(), &metrics, &strained_analysis(), &[], &Config::default());

        assert_eq!(report.commands, Vec::new());
    }

    #[cfg(windows)]
    #[test]
    fn windows_suggestions_use_powershell() {
        let commands: Vec<String> = strained_report()
            .commands
            .into_iter()
            .map(|suggested| suggested.command)
            .collect();

        assert_eq!(
            commands,
            vec![
                "(Get-Process -Id 700).PriorityClass = 'Idle'".to_string(),
                "Stop-Process -Id 700".to_string(),
                "Stop-Process -Id 701".to_string(),
                "system-monitor monitor".to_string(),
                "system-monitor clean-temp".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_report_is_laid_out_in_sections() {
        assert_eq!(
            strained_report().render(DoctorFormat::Report),
            "\
=== System Doctor ===

System
  Host: studio
  OS: macOS 27.2
  Kernel: 25.2.0
  CPU cores: 10
  Memory: 16 GiB

Vital signs
  Health: ALERT
  CPU: 24.0%
  Memory: 85.0%
  Swap: n/a
  Temperature: 91.5°C (threshold 80°C)
  Fullest disk: 59.0%

Findings
  High Memory Usage: Memory at 85% (threshold: 80%)
  High Temperature: Temperature at 91.5°C (threshold: 80°C)
  Swap usage at 94% (13 GiB / 14 GiB)
  Zombie process: defunct (PID: 9)

Top processes by CPU
  kernel_task (pid 702): 250.0% CPU, 8 GiB
  encoder (pid 700): 180.0% CPU, 2 GiB
  browser (pid 701): 12.5% CPU, 6 GiB

Top processes by memory
  kernel_task (pid 702): 250.0% CPU, 8 GiB
  browser (pid 701): 12.5% CPU, 6 GiB
  encoder (pid 700): 180.0% CPU, 2 GiB

Hottest sensors
  pACC: 91.5°C
  GPU: 60.0°C

Temporary files
  3 GiB in 1200 files

Recommendations
  Critical: High memory usage detected - Consider closing unused applications
  Close unused applications or add more RAM

Suggested commands
  renice 15 -p 700  # lower the priority of encoder
  kill 700  # stop encoder (unsaved work is lost)
  kill 701  # stop browser (unsaved work is lost)
  system-monitor monitor  # throttle the hottest processes interactively
  system-monitor clean-temp  # review and delete old temporary files"
        );
    }

    #[test]
    fn empty_sections_say_none() {
        assert_eq!(
            quiet_report().render(DoctorFormat::Report),
            "\
=== System Doctor ===

System
  Host: studio
  OS: macOS 27.2
  Kernel: 25.2.0
  CPU cores: 10
  Memory: 16 GiB

Vital signs
  Health: OK
  CPU: 5.0%
  Memory: 30.0%
  Swap: n/a
  Temperature: n/a (threshold 80°C)
  Fullest disk: n/a

Findings
  none

Top processes by CPU
  none

Top processes by memory
  none

Hottest sensors
  none

Temporary files
  0 B in 0 files

Recommendations
  none

Suggested commands
  none"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_prompt_is_markdown_ready_to_paste() {
        assert_eq!(
            strained_report().render(DoctorFormat::Prompt),
            "\
I'm troubleshooting a computer that feels slow, hot or short on memory. Below is a diagnostic \
snapshot from system-monitor. Tell me the most likely cause, what to check next, and which of the \
suggested commands are safe to run.

## System
- OS: macOS 27.2
- Kernel: 25.2.0
- CPU cores: 10
- Memory: 16 GiB

## Vital signs
- Health: ALERT
- CPU: 24.0%
- Memory: 85.0%
- Swap: n/a
- Temperature: 91.5°C (threshold 80°C)
- Fullest disk: 59.0%

## Findings
- High Memory Usage: Memory at 85% (threshold: 80%)
- High Temperature: Temperature at 91.5°C (threshold: 80°C)
- Swap usage at 94% (13 GiB / 14 GiB)
- Zombie process: defunct (PID: 9)

## Top processes by CPU
- kernel_task (pid 702): 250.0% CPU, 8 GiB
- encoder (pid 700): 180.0% CPU, 2 GiB
- browser (pid 701): 12.5% CPU, 6 GiB

## Top processes by memory
- kernel_task (pid 702): 250.0% CPU, 8 GiB
- browser (pid 701): 12.5% CPU, 6 GiB
- encoder (pid 700): 180.0% CPU, 2 GiB

## Hottest sensors
- pACC: 91.5°C
- GPU: 60.0°C

## Temporary files
- 3 GiB in 1200 files

## Recommendations
- Critical: High memory usage detected - Consider closing unused applications
- Close unused applications or add more RAM

## Suggested commands
- `renice 15 -p 700` to lower the priority of encoder
- `kill 700` to stop encoder (unsaved work is lost)
- `kill 701` to stop browser (unsaved work is lost)
- `system-monitor monitor` to throttle the hottest processes interactively
- `system-monitor clean-temp` to review and delete old temporary files"
        );
    }

    #[test]
    fn the_prompt_leaves_the_hostname_out() {
        let prompt = strained_report().render(DoctorFormat::Prompt);

        assert!(prompt.starts_with(PROMPT_PREAMBLE));
        assert!(!prompt.contains("studio"));
    }
}
