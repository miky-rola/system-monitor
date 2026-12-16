use std::collections::HashMap;
use std::time::{Duration, Instant};
use humansize::{format_size, BINARY};
use crate::alerts::{Alert, AlertSource, WatchMetric};
use crate::config::WatchRule;
use crate::types::ProcessMetrics;

const BYTES_PER_MEBIBYTE: f64 = 1024.0 * 1024.0;

#[derive(Default)]
pub struct Watchdog {
    breach_started: HashMap<AlertSource, Instant>,
}

impl Watchdog {
    pub fn evaluate(
        &mut self,
        rules: &[WatchRule],
        processes: &[ProcessMetrics],
        now: Instant,
    ) -> Vec<Alert> {
        let mut alerts = Vec::new();

        for rule in rules.iter().filter(|rule| rule.problem().is_none()) {
            let needle = rule.process.to_lowercase();
            let matching: Vec<&ProcessMetrics> = processes
                .iter()
                .filter(|process| process.name.to_lowercase().contains(&needle))
                .collect();
            let count = match matching.len() {
                1 => "1 process".to_string(),
                several => format!("{several} processes"),
            };

            if let Some(limit_mb) = rule.memory_mb {
                let source = AlertSource::Watch {
                    process: rule.process.clone(),
                    metric: WatchMetric::Memory,
                };
                let used: u64 = matching.iter().map(|process| process.memory_usage).sum();
                let limit = (limit_mb * BYTES_PER_MEBIBYTE) as u64;

                if let Some(lasted) = self.lasted(&source, used > limit, now, rule.for_secs) {
                    alerts.push(Alert {
                        source,
                        title: format!("Watch: {} memory", rule.process),
                        body: format!(
                            "{} is using {} across {count} (limit: {}){}",
                            rule.process,
                            format_size(used, BINARY),
                            format_size(limit, BINARY),
                            sustained_note(rule.for_secs, lasted),
                        ),
                    });
                }
            }

            if let Some(limit) = rule.cpu_percent {
                let source = AlertSource::Watch {
                    process: rule.process.clone(),
                    metric: WatchMetric::Cpu,
                };
                let used: f64 = matching.iter().map(|process| f64::from(process.cpu_usage)).sum();

                if let Some(lasted) = self.lasted(&source, used > limit, now, rule.for_secs) {
                    alerts.push(Alert {
                        source,
                        title: format!("Watch: {} CPU", rule.process),
                        body: format!(
                            "{} is using {used:.1}% CPU across {count} (limit: {limit}%){}",
                            rule.process,
                            sustained_note(rule.for_secs, lasted),
                        ),
                    });
                }
            }
        }

        alerts
    }

    fn lasted(
        &mut self,
        source: &AlertSource,
        exceeded: bool,
        now: Instant,
        for_secs: u64,
    ) -> Option<Duration> {
        if !exceeded {
            self.breach_started.remove(source);
            return None;
        }

        let started = *self.breach_started.entry(source.clone()).or_insert(now);
        Some(now.duration_since(started)).filter(|lasted| lasted.as_secs() >= for_secs)
    }
}

fn sustained_note(for_secs: u64, lasted: Duration) -> String {
    if for_secs == 0 {
        String::new()
    } else {
        format!(", sustained for {}s", lasted.as_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn rule(process: &str, memory_mb: Option<f64>, cpu_percent: Option<f64>, for_secs: u64) -> WatchRule {
        WatchRule {
            process: process.to_string(),
            memory_mb,
            cpu_percent,
            for_secs,
        }
    }

    fn sources(alerts: &[Alert]) -> Vec<AlertSource> {
        alerts.iter().map(|alert| alert.source.clone()).collect()
    }

    fn watch(process: &str, metric: WatchMetric) -> AlertSource {
        AlertSource::Watch { process: process.to_string(), metric }
    }

    #[test]
    fn memory_is_judged_on_the_combined_total() {
        let processes = vec![
            ProcessMetrics::fixture("node", 10, 1.0, 5 * GIB),
            ProcessMetrics::fixture("node", 11, 1.0, 4 * GIB),
            ProcessMetrics::fixture("postgres", 12, 1.0, 20 * GIB),
        ];

        let alerts = Watchdog::default().evaluate(
            &[rule("node", Some(8192.0), None, 0)],
            &processes,
            Instant::now(),
        );

        assert_eq!(
            alerts,
            vec![Alert {
                source: watch("node", WatchMetric::Memory),
                title: "Watch: node memory".to_string(),
                body: "node is using 9 GiB across 2 processes (limit: 8 GiB)".to_string(),
            }]
        );
    }

    #[test]
    fn nothing_alerts_under_the_limit() {
        let processes = vec![ProcessMetrics::fixture("node", 10, 40.0, GIB)];

        let alerts = Watchdog::default().evaluate(
            &[rule("node", Some(8192.0), Some(100.0), 0)],
            &processes,
            Instant::now(),
        );

        assert_eq!(alerts, Vec::new());
    }

    #[test]
    fn names_match_as_case_insensitive_substrings() {
        let processes = vec![ProcessMetrics::fixture("Ollama Helper (GPU)", 10, 1.0, 9 * GIB)];

        let alerts = Watchdog::default().evaluate(
            &[rule("ollama", Some(8192.0), None, 0)],
            &processes,
            Instant::now(),
        );

        assert_eq!(
            alerts,
            vec![Alert {
                source: watch("ollama", WatchMetric::Memory),
                title: "Watch: ollama memory".to_string(),
                body: "ollama is using 9 GiB across 1 process (limit: 8 GiB)".to_string(),
            }]
        );
    }

    #[test]
    fn cpu_alerts_only_after_staying_over_the_limit() {
        let processes = vec![
            ProcessMetrics::fixture("ollama", 10, 212.0, GIB),
            ProcessMetrics::fixture("ollama", 11, 100.0, GIB),
        ];
        let rules = [rule("ollama", None, Some(100.0), 300)];
        let mut watchdog = Watchdog::default();
        let start = Instant::now();

        assert_eq!(watchdog.evaluate(&rules, &processes, start), Vec::new());
        assert_eq!(
            watchdog.evaluate(&rules, &processes, start + Duration::from_secs(299)),
            Vec::new()
        );
        assert_eq!(
            watchdog.evaluate(&rules, &processes, start + Duration::from_secs(300)),
            vec![Alert {
                source: watch("ollama", WatchMetric::Cpu),
                title: "Watch: ollama CPU".to_string(),
                body: "ollama is using 312.0% CPU across 2 processes (limit: 100%), sustained for 300s"
                    .to_string(),
            }]
        );
    }

    #[test]
    fn dipping_under_the_limit_restarts_the_clock() {
        let busy = vec![ProcessMetrics::fixture("ollama", 10, 150.0, GIB)];
        let idle = vec![ProcessMetrics::fixture("ollama", 10, 5.0, GIB)];
        let rules = [rule("ollama", None, Some(100.0), 300)];
        let mut watchdog = Watchdog::default();
        let start = Instant::now();

        watchdog.evaluate(&rules, &busy, start);
        watchdog.evaluate(&rules, &idle, start + Duration::from_secs(200));
        watchdog.evaluate(&rules, &busy, start + Duration::from_secs(250));

        assert_eq!(
            watchdog.evaluate(&rules, &busy, start + Duration::from_secs(400)),
            Vec::new()
        );
        assert_eq!(
            sources(&watchdog.evaluate(&rules, &busy, start + Duration::from_secs(550))),
            vec![watch("ollama", WatchMetric::Cpu)]
        );
    }

    #[test]
    fn a_rule_can_breach_both_limits_at_once() {
        let processes = vec![ProcessMetrics::fixture("ollama", 10, 250.0, 9 * GIB)];

        let alerts = Watchdog::default().evaluate(
            &[rule("ollama", Some(8192.0), Some(100.0), 0)],
            &processes,
            Instant::now(),
        );

        assert_eq!(
            sources(&alerts),
            vec![watch("ollama", WatchMetric::Memory), watch("ollama", WatchMetric::Cpu)]
        );
    }

    #[test]
    fn unusable_rules_are_skipped() {
        let processes = vec![ProcessMetrics::fixture("node", 10, 900.0, 64 * GIB)];

        let alerts = Watchdog::default().evaluate(
            &[rule("node", None, None, 0), rule("", Some(1.0), Some(1.0), 0)],
            &processes,
            Instant::now(),
        );

        assert_eq!(alerts, Vec::new());
    }
}
