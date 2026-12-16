use crate::config::Config;
use crate::types::SystemMetrics;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchMetric {
    Memory,
    Cpu,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AlertSource {
    Cpu,
    Memory,
    Temperature,
    Disk,
    Watch { process: String, metric: WatchMetric },
    Coolant,
}

impl AlertSource {
    pub fn slug(&self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Temperature => "temperature",
            Self::Disk => "disk",
            Self::Watch { metric: WatchMetric::Memory, .. } => "watch_memory",
            Self::Watch { metric: WatchMetric::Cpu, .. } => "watch_cpu",
            Self::Coolant => "coolant",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub source: AlertSource,
    pub title: String,
    pub body: String,
}

pub fn threshold_alerts(metrics: &SystemMetrics, config: &Config) -> Vec<Alert> {
    let enabled = &config.notifications;
    let thresholds = &config.thresholds;
    let mut alerts = Vec::new();

    let cpu = metrics.average_cpu_percent();
    if enabled.cpu_alert && cpu > thresholds.cpu_percent {
        alerts.push(Alert {
            source: AlertSource::Cpu,
            title: "High CPU Usage".to_string(),
            body: format!("Average CPU at {cpu:.1}% (threshold: {}%)", thresholds.cpu_percent),
        });
    }

    let memory = metrics.memory_percent();
    if enabled.memory_alert && memory > thresholds.memory_percent {
        alerts.push(Alert {
            source: AlertSource::Memory,
            title: "High Memory Usage".to_string(),
            body: format!("Memory at {memory:.0}% (threshold: {:.0}%)", thresholds.memory_percent),
        });
    }

    let hottest = metrics.temperature.hottest_celsius().map_or(0.0, f64::from);
    if enabled.temperature_alert && hottest > thresholds.temperature_celsius {
        alerts.push(Alert {
            source: AlertSource::Temperature,
            title: "High Temperature".to_string(),
            body: format!(
                "Temperature at {hottest:.1}°C (threshold: {}°C)",
                thresholds.temperature_celsius
            ),
        });
    }

    let fullest_disk = metrics.fullest_disk_percent().unwrap_or(0.0);
    if enabled.disk_alert && fullest_disk > thresholds.disk_percent {
        alerts.push(Alert {
            source: AlertSource::Disk,
            title: "High Disk Usage".to_string(),
            body: format!("Disk usage exceeds {}%", thresholds.disk_percent),
        });
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DiskMetrics, TemperatureReading};

    #[test]
    fn every_source_has_a_distinct_slug() {
        assert_eq!(
            [
                AlertSource::Cpu.slug(),
                AlertSource::Memory.slug(),
                AlertSource::Temperature.slug(),
                AlertSource::Disk.slug(),
                AlertSource::Watch { process: "node".to_string(), metric: WatchMetric::Memory }.slug(),
                AlertSource::Watch { process: "node".to_string(), metric: WatchMetric::Cpu }.slug(),
                AlertSource::Coolant.slug(),
            ],
            ["cpu", "memory", "temperature", "disk", "watch_memory", "watch_cpu", "coolant"]
        );
    }

    #[test]
    fn nothing_alerts_below_the_thresholds() {
        let metrics = SystemMetrics::fixture(10.0, 40, 100);

        assert_eq!(threshold_alerts(&metrics, &Config::default()), Vec::new());
    }

    #[test]
    fn high_cpu_alerts_with_the_measured_value() {
        let metrics = SystemMetrics::fixture(95.0, 40, 100);

        assert_eq!(
            threshold_alerts(&metrics, &Config::default()),
            vec![Alert {
                source: AlertSource::Cpu,
                title: "High CPU Usage".to_string(),
                body: "Average CPU at 95.0% (threshold: 90%)".to_string(),
            }]
        );
    }

    #[test]
    fn high_memory_alerts_with_the_measured_value() {
        let metrics = SystemMetrics::fixture(10.0, 85, 100);

        assert_eq!(
            threshold_alerts(&metrics, &Config::default()),
            vec![Alert {
                source: AlertSource::Memory,
                title: "High Memory Usage".to_string(),
                body: "Memory at 85% (threshold: 80%)".to_string(),
            }]
        );
    }

    #[test]
    fn high_temperature_alerts_with_the_hottest_sensor() {
        let mut metrics = SystemMetrics::fixture(10.0, 40, 100);
        metrics.temperature.components.insert(
            "CPU".to_string(),
            TemperatureReading { celsius: 95.0, fahrenheit: 203.0 },
        );

        assert_eq!(
            threshold_alerts(&metrics, &Config::default()),
            vec![Alert {
                source: AlertSource::Temperature,
                title: "High Temperature".to_string(),
                body: "Temperature at 95.0°C (threshold: 80°C)".to_string(),
            }]
        );
    }

    #[test]
    fn a_full_disk_alerts() {
        let mut metrics = SystemMetrics::fixture(10.0, 40, 100);
        metrics.disk_usage.insert(
            "/".to_string(),
            DiskMetrics { total: 1000, used: 950, read_rate: 0.0, write_rate: 0.0 },
        );

        assert_eq!(
            threshold_alerts(&metrics, &Config::default()),
            vec![Alert {
                source: AlertSource::Disk,
                title: "High Disk Usage".to_string(),
                body: "Disk usage exceeds 90%".to_string(),
            }]
        );
    }

    #[test]
    fn a_disabled_alert_kind_is_skipped() {
        let metrics = SystemMetrics::fixture(95.0, 85, 100);
        let mut config = Config::default();
        config.notifications.cpu_alert = false;

        let sources: Vec<AlertSource> = threshold_alerts(&metrics, &config)
            .into_iter()
            .map(|alert| alert.source)
            .collect();

        assert_eq!(sources, vec![AlertSource::Memory]);
    }

    #[test]
    fn custom_thresholds_are_respected() {
        let metrics = SystemMetrics::fixture(80.0, 60, 100);
        let mut config = Config::default();
        config.thresholds.cpu_percent = 70.0;
        config.thresholds.memory_percent = 50.0;

        let sources: Vec<AlertSource> = threshold_alerts(&metrics, &config)
            .into_iter()
            .map(|alert| alert.source)
            .collect();

        assert_eq!(sources, vec![AlertSource::Cpu, AlertSource::Memory]);
    }
}
