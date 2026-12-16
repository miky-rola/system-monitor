use std::collections::{HashMap, HashSet};
use std::time::Instant;
use crate::alerts::{Alert, AlertSource};
use crate::config::Config;

pub struct NotificationManager {
    last_sent: HashMap<AlertSource, Instant>,
    previously_active: HashSet<AlertSource>,
    cooldown_secs: u64,
}

impl NotificationManager {
    pub fn new(cooldown_secs: u64) -> Self {
        Self {
            last_sent: HashMap::new(),
            previously_active: HashSet::new(),
            cooldown_secs,
        }
    }

    pub fn dispatch(&mut self, active: &[Alert], config: &Config) {
        if !config.notifications.enabled {
            return;
        }

        for alert in self.due(active, Instant::now()) {
            deliver(alert, config);
        }
    }

    fn due<'a>(&mut self, active: &'a [Alert], now: Instant) -> Vec<&'a Alert> {
        let mut due = Vec::new();

        for alert in active {
            let cooled_down = match self.last_sent.get(&alert.source) {
                Some(last) => now.duration_since(*last).as_secs() >= self.cooldown_secs,
                None => true,
            };
            if cooled_down || !self.previously_active.contains(&alert.source) {
                self.last_sent.insert(alert.source.clone(), now);
                due.push(alert);
            }
        }

        self.previously_active = active.iter().map(|alert| alert.source.clone()).collect();
        due
    }
}

pub fn announce(alert: &Alert, config: &Config) {
    if config.notifications.enabled {
        deliver(alert, config);
    }
}

fn deliver(alert: &Alert, config: &Config) {
    if config.notifications.desktop {
        match deliver_notification(&alert.title, &alert.body) {
            Ok(()) => log::info!("Notification sent: {}", alert.title),
            Err(e) => log::warn!("Failed to send notification: {e}"),
        }
    }

    if let Some(url) = &config.notifications.webhook_url {
        match crate::webhook::post_alert(url, config.notifications.webhook_format, alert) {
            Ok(()) => log::info!("Webhook sent: {}", alert.title),
            Err(e) => log::warn!("Failed to send webhook: {e}"),
        }
    }
}

#[cfg(target_os = "macos")]
fn deliver_notification(title: &str, body: &str) -> Result<(), String> {
    let script = format!(
        "display notification \"{}\" with title \"{}\"",
        escape_applescript(body),
        escape_applescript(title),
    );
    let status = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .status()
        .map_err(|e| e.to_string())?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("osascript exited with {status}"))
    }
}

#[cfg(target_os = "macos")]
fn escape_applescript(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(not(target_os = "macos"))]
fn deliver_notification(title: &str, body: &str) -> Result<(), String> {
    notify_rust::Notification::new()
        .summary(title)
        .body(body)
        .show()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn alert(source: AlertSource) -> Alert {
        Alert {
            source,
            title: "title".to_string(),
            body: "body".to_string(),
        }
    }

    #[test]
    fn a_new_alert_is_due() {
        let mut manager = NotificationManager::new(300);
        let active = vec![alert(AlertSource::Cpu)];

        assert_eq!(manager.due(&active, Instant::now()), vec![&active[0]]);
    }

    #[test]
    fn a_continuing_alert_waits_for_the_cooldown() {
        let mut manager = NotificationManager::new(300);
        let active = vec![alert(AlertSource::Cpu)];
        let start = Instant::now();
        manager.due(&active, start);

        assert_eq!(
            manager.due(&active, start + Duration::from_secs(299)),
            Vec::<&Alert>::new()
        );
    }

    #[test]
    fn a_continuing_alert_is_due_again_after_the_cooldown() {
        let mut manager = NotificationManager::new(300);
        let active = vec![alert(AlertSource::Cpu)];
        let start = Instant::now();
        manager.due(&active, start);

        assert_eq!(
            manager.due(&active, start + Duration::from_secs(300)),
            vec![&active[0]]
        );
    }

    #[test]
    fn an_alert_that_clears_and_returns_is_due_immediately() {
        let mut manager = NotificationManager::new(300);
        let active = vec![alert(AlertSource::Memory)];
        let start = Instant::now();
        manager.due(&active, start);
        manager.due(&[], start + Duration::from_secs(1));

        assert_eq!(
            manager.due(&active, start + Duration::from_secs(2)),
            vec![&active[0]]
        );
    }

    #[test]
    fn each_source_is_gated_separately() {
        let mut manager = NotificationManager::new(300);
        let start = Instant::now();
        manager.due(&[alert(AlertSource::Cpu)], start);
        let both = vec![alert(AlertSource::Cpu), alert(AlertSource::Disk)];

        assert_eq!(
            manager.due(&both, start + Duration::from_secs(1)),
            vec![&both[1]]
        );
    }

    #[test]
    fn disabled_notifications_deliver_nothing() {
        let mut manager = NotificationManager::new(300);
        let mut config = Config::default();
        config.notifications.enabled = false;

        manager.dispatch(&[alert(AlertSource::Cpu)], &config);

        assert!(manager.last_sent.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn applescript_escaping_handles_quotes_and_backslashes() {
        assert_eq!(escape_applescript("plain"), "plain");
        assert_eq!(escape_applescript(r#"say "hi""#), r#"say \"hi\""#);
        assert_eq!(escape_applescript(r"a\b"), r"a\\b");
    }
}
