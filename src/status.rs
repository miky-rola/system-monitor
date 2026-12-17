use serde::Serialize;
use sysinfo::PidExt;
use crate::alerts::threshold_alerts;
use crate::config::Config;
use crate::types::{ProcessMetrics, SystemMetrics};

const SCHEMA_VERSION: u32 = 1;
const TOP_PROCESS_COUNT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StatusFormat {
    Full,
    Short,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Ok,
    Alert,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct StatusAlert {
    pub kind: &'static str,
    pub title: String,
    pub message: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct ProcessSummary {
    pub name: String,
    pub pid: u32,
    pub cpu_percent: f64,
    pub memory_bytes: u64,
}

impl From<&ProcessMetrics> for ProcessSummary {
    fn from(process: &ProcessMetrics) -> Self {
        Self {
            name: process.name.clone(),
            pid: process.pid.as_u32(),
            cpu_percent: round_to_tenth(f64::from(process.cpu_usage)),
            memory_bytes: process.memory_usage,
        }
    }
}

#[derive(Debug, PartialEq, Serialize)]
pub struct StatusSnapshot {
    pub schema_version: u32,
    pub health: Health,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub swap_percent: Option<f64>,
    pub temperature_celsius: Option<f64>,
    pub disk_percent: Option<f64>,
    pub alerts: Vec<StatusAlert>,
    pub top_processes: Vec<ProcessSummary>,
}

impl StatusSnapshot {
    pub fn capture(metrics: &SystemMetrics, config: &Config) -> Self {
        let alerts: Vec<StatusAlert> = threshold_alerts(metrics, config)
            .into_iter()
            .map(|alert| StatusAlert {
                kind: alert.source.slug(),
                title: alert.title,
                message: alert.body,
            })
            .collect();

        let mut busiest: Vec<&ProcessMetrics> = metrics
            .process_metrics
            .iter()
            .filter(|process| process.pid.as_u32() != std::process::id())
            .collect();
        busiest.sort_by(|a, b| b.cpu_usage.total_cmp(&a.cpu_usage));

        Self {
            schema_version: SCHEMA_VERSION,
            health: if alerts.is_empty() { Health::Ok } else { Health::Alert },
            cpu_percent: round_to_tenth(metrics.average_cpu_percent()),
            memory_percent: round_to_tenth(metrics.memory_percent()),
            swap_percent: (metrics.swap_total > 0).then(|| {
                round_to_tenth(metrics.swap_usage as f64 / metrics.swap_total as f64 * 100.0)
            }),
            temperature_celsius: metrics
                .temperature
                .hottest_celsius()
                .map(|celsius| round_to_tenth(f64::from(celsius))),
            disk_percent: metrics.fullest_disk_percent().map(round_to_tenth),
            alerts,
            top_processes: busiest
                .into_iter()
                .take(TOP_PROCESS_COUNT)
                .map(ProcessSummary::from)
                .collect(),
        }
    }

    pub fn render(&self, format: StatusFormat) -> String {
        match format {
            StatusFormat::Json => {
                serde_json::to_string(self).expect("a status snapshot always serializes")
            }
            StatusFormat::Short => {
                let mut parts = vec![
                    format!("CPU {:.0}%", self.cpu_percent),
                    format!("MEM {:.0}%", self.memory_percent),
                ];
                if let Some(celsius) = self.temperature_celsius {
                    parts.push(format!("{celsius:.0}°C"));
                }
                parts.push(match self.health {
                    Health::Ok => "OK".to_string(),
                    Health::Alert => {
                        let kinds: Vec<&str> = self.alerts.iter().map(|alert| alert.kind).collect();
                        format!("ALERT: {}", kinds.join(", "))
                    }
                });
                parts.join(" | ")
            }
            StatusFormat::Full => {
                let mut lines = vec![
                    format!("Health:      {}", match self.health {
                        Health::Ok => "OK",
                        Health::Alert => "ALERT",
                    }),
                    format!("CPU:         {:.1}%", self.cpu_percent),
                    format!("Memory:      {:.1}%", self.memory_percent),
                    format!("Swap:        {}", optional_reading(self.swap_percent, "%")),
                    format!("Temperature: {}", optional_reading(self.temperature_celsius, "°C")),
                    format!("Disk:        {}", optional_reading(self.disk_percent, "% (fullest)")),
                ];
                if self.alerts.is_empty() {
                    lines.push("Alerts:      none".to_string());
                } else {
                    lines.push("Alerts:".to_string());
                    for alert in &self.alerts {
                        lines.push(format!("  - {}: {}", alert.title, alert.message));
                    }
                }
                lines.join("\n")
            }
        }
    }
}

pub fn optional_reading(value: Option<f64>, unit: &str) -> String {
    value.map_or_else(|| "n/a".to_string(), |value| format!("{value:.1}{unit}"))
}

fn round_to_tenth(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DiskMetrics, ProcessMetrics, TemperatureReading};

    fn calm_metrics() -> SystemMetrics {
        let mut metrics = SystemMetrics::fixture(14.2, 61, 100);
        metrics.swap_usage = 1;
        metrics.swap_total = 8;
        metrics.temperature.components.insert(
            "CPU".to_string(),
            TemperatureReading { celsius: 58.1, fahrenheit: 136.6 },
        );
        metrics.disk_usage.insert(
            "/".to_string(),
            DiskMetrics { total: 1000, used: 713, read_rate: 0.0, write_rate: 0.0 },
        );
        metrics
    }

    fn calm_snapshot() -> StatusSnapshot {
        StatusSnapshot {
            schema_version: 1,
            health: Health::Ok,
            cpu_percent: 14.2,
            memory_percent: 61.0,
            swap_percent: Some(12.5),
            temperature_celsius: Some(58.1),
            disk_percent: Some(71.3),
            alerts: Vec::new(),
            top_processes: Vec::new(),
        }
    }

    #[test]
    fn a_calm_system_is_captured_as_ok() {
        assert_eq!(
            StatusSnapshot::capture(&calm_metrics(), &Config::default()),
            calm_snapshot()
        );
    }

    #[test]
    fn breached_thresholds_are_captured_as_alerts() {
        let metrics = SystemMetrics::fixture(95.0, 85, 100);

        assert_eq!(
            StatusSnapshot::capture(&metrics, &Config::default()),
            StatusSnapshot {
                schema_version: 1,
                health: Health::Alert,
                cpu_percent: 95.0,
                memory_percent: 85.0,
                swap_percent: None,
                temperature_celsius: None,
                disk_percent: None,
                alerts: vec![
                    StatusAlert {
                        kind: "cpu",
                        title: "High CPU Usage".to_string(),
                        message: "Average CPU at 95.0% (threshold: 90%)".to_string(),
                    },
                    StatusAlert {
                        kind: "memory",
                        title: "High Memory Usage".to_string(),
                        message: "Memory at 85% (threshold: 80%)".to_string(),
                    },
                ],
                top_processes: Vec::new(),
            }
        );
    }

    #[test]
    fn the_busiest_processes_are_listed_first_and_capped() {
        let mut metrics = SystemMetrics::fixture(10.0, 40, 100);
        metrics.process_metrics = (1..=7)
            .map(|n| ProcessMetrics::fixture(&format!("p{n}"), n, n as f32 * 10.0, n as u64))
            .collect();

        let snapshot = StatusSnapshot::capture(&metrics, &Config::default());

        assert_eq!(
            snapshot.top_processes,
            (3..=7)
                .rev()
                .map(|n| ProcessSummary {
                    name: format!("p{n}"),
                    pid: n,
                    cpu_percent: f64::from(n) * 10.0,
                    memory_bytes: u64::from(n),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_sampling_process_is_left_out_of_the_busiest_list() {
        let mut metrics = SystemMetrics::fixture(10.0, 40, 100);
        metrics.process_metrics = vec![
            ProcessMetrics::fixture("system-monitor", std::process::id(), 99.0, 1),
            ProcessMetrics::fixture("node", 42, 20.0, 2),
        ];

        let snapshot = StatusSnapshot::capture(&metrics, &Config::default());

        assert_eq!(
            snapshot.top_processes,
            vec![ProcessSummary {
                name: "node".to_string(),
                pid: 42,
                cpu_percent: 20.0,
                memory_bytes: 2,
            }]
        );
    }

    #[test]
    fn the_short_line_fits_a_status_bar() {
        assert_eq!(
            calm_snapshot().render(StatusFormat::Short),
            "CPU 14% | MEM 61% | 58°C | OK"
        );
    }

    #[test]
    fn the_short_line_omits_an_unavailable_temperature() {
        let mut snapshot = calm_snapshot();
        snapshot.temperature_celsius = None;

        assert_eq!(snapshot.render(StatusFormat::Short), "CPU 14% | MEM 61% | OK");
    }

    #[test]
    fn the_short_line_names_what_is_alerting() {
        let snapshot = StatusSnapshot::capture(
            &SystemMetrics::fixture(95.0, 85, 100),
            &Config::default(),
        );

        assert_eq!(
            snapshot.render(StatusFormat::Short),
            "CPU 95% | MEM 85% | ALERT: cpu, memory"
        );
    }

    #[test]
    fn the_full_report_lists_every_reading() {
        assert_eq!(
            calm_snapshot().render(StatusFormat::Full),
            "Health:      OK\n\
             CPU:         14.2%\n\
             Memory:      61.0%\n\
             Swap:        12.5%\n\
             Temperature: 58.1°C\n\
             Disk:        71.3% (fullest)\n\
             Alerts:      none"
        );
    }

    #[test]
    fn the_full_report_spells_out_alerts_and_missing_readings() {
        let snapshot = StatusSnapshot::capture(
            &SystemMetrics::fixture(10.0, 85, 100),
            &Config::default(),
        );

        assert_eq!(
            snapshot.render(StatusFormat::Full),
            "Health:      ALERT\n\
             CPU:         10.0%\n\
             Memory:      85.0%\n\
             Swap:        n/a\n\
             Temperature: n/a\n\
             Disk:        n/a\n\
             Alerts:\n  \
             - High Memory Usage: Memory at 85% (threshold: 80%)"
        );
    }

    #[test]
    fn the_json_output_has_a_stable_shape() {
        let mut snapshot = calm_snapshot();
        snapshot.temperature_celsius = None;
        snapshot.top_processes = vec![ProcessSummary {
            name: "node".to_string(),
            pid: 42,
            cpu_percent: 88.0,
            memory_bytes: 1024,
        }];

        let parsed: serde_json::Value =
            serde_json::from_str(&snapshot.render(StatusFormat::Json)).unwrap();

        assert_eq!(
            parsed,
            serde_json::json!({
                "schema_version": 1,
                "health": "ok",
                "cpu_percent": 14.2,
                "memory_percent": 61.0,
                "swap_percent": 12.5,
                "temperature_celsius": null,
                "disk_percent": 71.3,
                "alerts": [],
                "top_processes": [
                    { "name": "node", "pid": 42, "cpu_percent": 88.0, "memory_bytes": 1024 }
                ]
            })
        );
    }

    #[test]
    fn the_json_output_is_a_single_line() {
        assert!(!calm_snapshot().render(StatusFormat::Json).contains('\n'));
    }
}
