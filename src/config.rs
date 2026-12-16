use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct Config {
    pub monitoring: MonitoringConfig,
    pub thresholds: ThresholdConfig,
    pub notifications: NotificationConfig,
    pub daemon: DaemonConfig,
    pub coolant: CoolantConfig,
    pub watch: Vec<WatchRule>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct WatchRule {
    pub process: String,
    #[serde(default)]
    pub memory_mb: Option<f64>,
    #[serde(default)]
    pub cpu_percent: Option<f64>,
    #[serde(default)]
    pub for_secs: u64,
}

impl WatchRule {
    pub fn problem(&self) -> Option<&'static str> {
        if self.process.trim().is_empty() {
            Some("its process name is empty")
        } else if self.memory_mb.is_none() && self.cpu_percent.is_none() {
            Some("it sets neither memory_mb nor cpu_percent")
        } else {
            None
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct MonitoringConfig {
    pub duration_secs: u64,
    pub sample_interval_secs: u64,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct ThresholdConfig {
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub temperature_celsius: f64,
    pub disk_percent: f64,
    pub swap_percent: f64,
    pub browser_memory_mb: f64,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub desktop: bool,
    pub cpu_alert: bool,
    pub memory_alert: bool,
    pub temperature_alert: bool,
    pub disk_alert: bool,
    pub cooldown_secs: u64,
    pub webhook_url: Option<String>,
    pub webhook_format: WebhookFormat,
}

#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Auto,
    Generic,
    Slack,
    Discord,
    Ntfy,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct DaemonConfig {
    pub check_interval_secs: u64,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct CoolantConfig {
    pub enabled: bool,
    pub top_processes: usize,
    pub nice_level: i32,
    pub auto_daemon: bool,
    pub consecutive_checks: u32,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            duration_secs: 30,
            sample_interval_secs: 5,
        }
    }
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            cpu_percent: 90.0,
            memory_percent: 80.0,
            temperature_celsius: 80.0,
            disk_percent: 90.0,
            swap_percent: 80.0,
            browser_memory_mb: 1024.0,
        }
    }
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            desktop: true,
            cpu_alert: true,
            memory_alert: true,
            temperature_alert: true,
            disk_alert: true,
            cooldown_secs: 300,
            webhook_url: None,
            webhook_format: WebhookFormat::Auto,
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: 60,
        }
    }
}

impl Default for CoolantConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            top_processes: 3,
            nice_level: 15,
            auto_daemon: false,
            consecutive_checks: 3,
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("system-monitor").join("config.toml"))
}

pub fn load(path: Option<&Path>) -> Config {
    let config_path = path
        .map(PathBuf::from)
        .or_else(default_config_path);

    let Some(config_path) = config_path else {
        return Config::default();
    };

    let Ok(contents) = std::fs::read_to_string(&config_path) else {
        return Config::default();
    };

    let mut config: Config = toml::from_str(&contents).unwrap_or_else(|e| {
        log::warn!("Failed to parse config at {}: {e}", config_path.display());
        Config::default()
    });

    let webhook_url = config
        .notifications
        .webhook_url
        .take()
        .filter(|url| !url.trim().is_empty());
    config.notifications.webhook_url = match webhook_url.as_deref().map(crate::webhook::validate_url) {
        Some(Ok(())) => webhook_url,
        Some(Err(reason)) => {
            log::warn!("Ignoring notifications.webhook_url: {reason}");
            None
        }
        None => None,
    };

    config
}

pub fn display_config(config: &Config) {
    println!("Config file location: {}", default_config_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unknown".to_string()));
    println!();
    println!("[monitoring]");
    println!("  duration_secs = {}", config.monitoring.duration_secs);
    println!("  sample_interval_secs = {}", config.monitoring.sample_interval_secs);
    println!();
    println!("[thresholds]");
    println!("  cpu_percent = {}", config.thresholds.cpu_percent);
    println!("  memory_percent = {}", config.thresholds.memory_percent);
    println!("  temperature_celsius = {}", config.thresholds.temperature_celsius);
    println!("  disk_percent = {}", config.thresholds.disk_percent);
    println!("  swap_percent = {}", config.thresholds.swap_percent);
    println!("  browser_memory_mb = {}", config.thresholds.browser_memory_mb);
    println!();
    println!("[notifications]");
    println!("  enabled = {}", config.notifications.enabled);
    println!("  desktop = {}", config.notifications.desktop);
    println!("  cpu_alert = {}", config.notifications.cpu_alert);
    println!("  memory_alert = {}", config.notifications.memory_alert);
    println!("  temperature_alert = {}", config.notifications.temperature_alert);
    println!("  disk_alert = {}", config.notifications.disk_alert);
    println!("  cooldown_secs = {}", config.notifications.cooldown_secs);
    match &config.notifications.webhook_url {
        Some(url) => println!("  webhook_url = (set, host {})", crate::webhook::host_of(url)),
        None => println!("  webhook_url = (not set)"),
    }
    println!("  webhook_format = {}", format!("{:?}", config.notifications.webhook_format).to_lowercase());
    println!();
    println!("[daemon]");
    println!("  check_interval_secs = {}", config.daemon.check_interval_secs);
    println!();
    println!("[coolant]");
    println!("  enabled = {}", config.coolant.enabled);
    println!("  top_processes = {}", config.coolant.top_processes);
    println!("  nice_level = {}", config.coolant.nice_level);
    println!("  auto_daemon = {}", config.coolant.auto_daemon);
    println!("  consecutive_checks = {}", config.coolant.consecutive_checks);
    println!("  allow = {:?}", config.coolant.allow);
    println!("  deny = {:?}", config.coolant.deny);

    for rule in &config.watch {
        println!();
        println!("[[watch]]");
        println!("  process = {:?}", rule.process);
        if let Some(memory_mb) = rule.memory_mb {
            println!("  memory_mb = {memory_mb}");
        }
        if let Some(cpu_percent) = rule.cpu_percent {
            println!("  cpu_percent = {cpu_percent}");
        }
        println!("  for_secs = {}", rule.for_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn default_config_has_expected_values() {
        let config = Config::default();

        assert_eq!(config, Config {
            monitoring: MonitoringConfig {
                duration_secs: 30,
                sample_interval_secs: 5,
            },
            thresholds: ThresholdConfig {
                cpu_percent: 90.0,
                memory_percent: 80.0,
                temperature_celsius: 80.0,
                disk_percent: 90.0,
                swap_percent: 80.0,
                browser_memory_mb: 1024.0,
            },
            notifications: NotificationConfig {
                enabled: true,
                desktop: true,
                cpu_alert: true,
                memory_alert: true,
                temperature_alert: true,
                disk_alert: true,
                cooldown_secs: 300,
                webhook_url: None,
                webhook_format: WebhookFormat::Auto,
            },
            daemon: DaemonConfig {
                check_interval_secs: 60,
            },
            coolant: CoolantConfig {
                enabled: true,
                top_processes: 3,
                nice_level: 15,
                auto_daemon: false,
                consecutive_checks: 3,
                allow: Vec::new(),
                deny: Vec::new(),
            },
            watch: Vec::new(),
        });
    }

    #[test]
    fn the_example_config_matches_the_defaults() {
        let example: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();

        assert_eq!(example, Config::default());
    }

    #[test]
    fn partial_toml_fills_missing_fields_with_defaults() {
        let toml_content = r#"
[thresholds]
cpu_percent = 75.0
"#;
        let config: Config = toml::from_str(toml_content).unwrap();

        assert_eq!(config.thresholds.cpu_percent, 75.0);
        assert_eq!(config.thresholds.memory_percent, 80.0);
        assert_eq!(config.monitoring, MonitoringConfig::default());
        assert_eq!(config.notifications, NotificationConfig::default());
        assert_eq!(config.daemon, DaemonConfig::default());
        assert_eq!(config.coolant, CoolantConfig::default());
    }

    #[test]
    fn full_toml_parses_all_fields() {
        let toml_content = r#"
[monitoring]
duration_secs = 60
sample_interval_secs = 10

[thresholds]
cpu_percent = 75.0
memory_percent = 70.0
temperature_celsius = 85.0
disk_percent = 95.0
swap_percent = 80.0
browser_memory_mb = 1024.0

[notifications]
enabled = false
desktop = false
cpu_alert = false
memory_alert = true
temperature_alert = false
disk_alert = true
cooldown_secs = 600
webhook_url = "https://ntfy.example.com/alerts"
webhook_format = "ntfy"

[daemon]
check_interval_secs = 120

[coolant]
enabled = false
top_processes = 5
nice_level = 10
auto_daemon = true
consecutive_checks = 2
allow = ["ollama", "node"]
deny = ["postgres"]

[[watch]]
process = "ollama"
memory_mb = 8192
cpu_percent = 100
for_secs = 300

[[watch]]
process = "node"
memory_mb = 4096
"#;
        let config: Config = toml::from_str(toml_content).unwrap();

        assert_eq!(config, Config {
            monitoring: MonitoringConfig {
                duration_secs: 60,
                sample_interval_secs: 10,
            },
            thresholds: ThresholdConfig {
                cpu_percent: 75.0,
                memory_percent: 70.0,
                temperature_celsius: 85.0,
                disk_percent: 95.0,
                swap_percent: 80.0,
                browser_memory_mb: 1024.0,
            },
            notifications: NotificationConfig {
                enabled: false,
                desktop: false,
                cpu_alert: false,
                memory_alert: true,
                temperature_alert: false,
                disk_alert: true,
                cooldown_secs: 600,
                webhook_url: Some("https://ntfy.example.com/alerts".to_string()),
                webhook_format: WebhookFormat::Ntfy,
            },
            daemon: DaemonConfig {
                check_interval_secs: 120,
            },
            coolant: CoolantConfig {
                enabled: false,
                top_processes: 5,
                nice_level: 10,
                auto_daemon: true,
                consecutive_checks: 2,
                allow: vec!["ollama".to_string(), "node".to_string()],
                deny: vec!["postgres".to_string()],
            },
            watch: vec![
                WatchRule {
                    process: "ollama".to_string(),
                    memory_mb: Some(8192.0),
                    cpu_percent: Some(100.0),
                    for_secs: 300,
                },
                WatchRule {
                    process: "node".to_string(),
                    memory_mb: Some(4096.0),
                    cpu_percent: None,
                    for_secs: 0,
                },
            ],
        });
    }

    #[test]
    fn missing_file_returns_defaults() {
        let config = load(Some(Path::new("/nonexistent/path/config.toml")));
        assert_eq!(config, Config::default());
    }

    #[test]
    fn invalid_toml_returns_defaults() {
        let mut tmpfile = tempfile::NamedTempFile::new().unwrap();
        tmpfile.write_all(b"this is not valid toml {{{").unwrap();

        let config = load(Some(tmpfile.path()));
        assert_eq!(config, Config::default());
    }

    #[test]
    fn a_watch_rule_needs_a_process_name_and_a_limit() {
        let rule = |process: &str, memory_mb, cpu_percent| WatchRule {
            process: process.to_string(),
            memory_mb,
            cpu_percent,
            for_secs: 0,
        };

        assert_eq!(
            [
                rule("node", Some(1.0), None).problem(),
                rule("node", None, Some(1.0)).problem(),
                rule("node", None, None).problem(),
                rule("  ", Some(1.0), None).problem(),
            ],
            [
                None,
                None,
                Some("it sets neither memory_mb nor cpu_percent"),
                Some("its process name is empty"),
            ]
        );
    }

    fn load_from(contents: &str) -> Config {
        let mut tmpfile = tempfile::NamedTempFile::new().unwrap();
        tmpfile.write_all(contents.as_bytes()).unwrap();
        load(Some(tmpfile.path()))
    }

    #[test]
    fn a_valid_webhook_url_is_kept() {
        let config = load_from("[notifications]\nwebhook_url = \"https://hooks.slack.com/services/T/B/x\"\n");

        assert_eq!(
            config.notifications.webhook_url.as_deref(),
            Some("https://hooks.slack.com/services/T/B/x")
        );
    }

    #[test]
    fn a_webhook_url_with_an_unsupported_scheme_is_dropped() {
        let config = load_from("[notifications]\nwebhook_url = \"file:///etc/passwd\"\n");

        assert_eq!(config.notifications.webhook_url, None);
    }

    #[test]
    fn an_empty_webhook_url_counts_as_unset() {
        let config = load_from("[notifications]\nwebhook_url = \"\"\n");

        assert_eq!(config.notifications.webhook_url, None);
    }

    #[test]
    fn valid_file_parses_correctly() {
        let mut tmpfile = tempfile::NamedTempFile::new().unwrap();
        write!(tmpfile, r#"
[daemon]
check_interval_secs = 30
"#).unwrap();

        let config = load(Some(tmpfile.path()));
        assert_eq!(config.daemon.check_interval_secs, 30);
        assert_eq!(config.monitoring, MonitoringConfig::default());
    }
}
