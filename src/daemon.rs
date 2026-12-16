use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use sysinfo::{System, SystemExt};
use crate::alerts::{threshold_alerts, Alert, AlertSource};
use crate::auto_coolant::CoolantGovernor;
use crate::config::Config;
use crate::coolant::apply_coolant;
use crate::metrics::collect_system_metrics;
use crate::notifications::{announce, NotificationManager};
use crate::security::{perform_security_analysis, generate_recommendations};
use crate::types::{MetricsScope, SystemMetrics};
use crate::watchdog::Watchdog;

enum LoopControl {
    Continue,
    Stop,
}

fn wait_for_shutdown(shutdown: &Receiver<()>, timeout: Duration) -> LoopControl {
    match shutdown.recv_timeout(timeout) {
        Ok(()) | Err(RecvTimeoutError::Disconnected) => LoopControl::Stop,
        Err(RecvTimeoutError::Timeout) => LoopControl::Continue,
    }
}

pub fn run_daemon(config: &Config) {
    let (signal_sender, shutdown) = mpsc::channel();

    ctrlc::set_handler(move || {
        let _ = signal_sender.send(());
    })
    .expect("Failed to set signal handler");

    log::info!(
        "Daemon started, checking every {}s",
        config.daemon.check_interval_secs,
    );
    println!(
        "Monitoring system every {}s. Press Ctrl+C to stop.",
        config.daemon.check_interval_secs,
    );

    let mut sys = System::new_all();
    #[cfg(target_os = "macos")]
    sys.refresh_all();
    #[cfg(not(target_os = "macos"))]
    sys.refresh_components_list();

    for rule in &config.watch {
        if let Some(problem) = rule.problem() {
            log::warn!("Ignoring [[watch]] rule for {:?}: {problem}", rule.process);
        }
    }

    let mut notification_manager = NotificationManager::new(config.notifications.cooldown_secs);
    let mut watchdog = Watchdog::default();
    let mut coolant_governor = CoolantGovernor::default();
    let interval = Duration::from_secs(config.daemon.check_interval_secs);
    let max_history = 10;
    let mut metrics_history: Vec<SystemMetrics> = Vec::with_capacity(max_history);

    loop {
        sys.refresh_all();
        let metrics = collect_system_metrics(&mut sys, MetricsScope::Light);

        log::debug!(
            "CPU: {:.1}%, Memory: {:.0}%",
            metrics.average_cpu_percent(),
            metrics.memory_percent(),
        );

        let mut active_alerts = threshold_alerts(&metrics, config);
        active_alerts.extend(watchdog.evaluate(&config.watch, &metrics.process_metrics, Instant::now()));
        notification_manager.dispatch(&active_alerts, config);

        let coolant_targets = coolant_governor.targets(&metrics, config);
        if !coolant_targets.is_empty() {
            let report = apply_coolant(&coolant_targets, &config.coolant);
            for error in &report.errors {
                log::warn!("Coolant failed: {error}");
            }
            if !report.cooled.is_empty() {
                let body = format!(
                    "Temperature stayed over {}°C for {} checks; lowered priority of {}",
                    config.thresholds.temperature_celsius,
                    config.coolant.consecutive_checks,
                    report.cooled.join(", "),
                );
                log::info!("Coolant applied: {body}");
                announce(
                    &Alert {
                        source: AlertSource::Coolant,
                        title: "Coolant applied".to_string(),
                        body,
                    },
                    config,
                );
            }
        }

        metrics_history.push(metrics);
        if metrics_history.len() > max_history {
            metrics_history.remove(0);
        }

        let security_analysis = perform_security_analysis(&sys, &metrics_history, config);
        let recommendations = generate_recommendations(&metrics_history, &security_analysis, config);

        for finding in &security_analysis.zombie_processes {
            log::warn!("Zombie process: {finding}");
        }
        for finding in &security_analysis.unusual_network_activity {
            log::warn!("Network: {finding}");
        }
        for finding in &security_analysis.swap_pressure {
            log::warn!("Swap: {finding}");
        }
        for rec in &recommendations {
            log::info!("Recommendation: {rec}");
        }

        match wait_for_shutdown(&shutdown, interval) {
            LoopControl::Stop => break,
            LoopControl::Continue => {}
        }
    }

    println!("Daemon stopped.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_stops_the_loop_without_waiting_for_the_interval() {
        let (sender, receiver) = mpsc::channel();
        sender.send(()).unwrap();

        let waited = Instant::now();
        let control = wait_for_shutdown(&receiver, Duration::from_secs(60));

        assert!(matches!(control, LoopControl::Stop));
        assert!(waited.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_dropped_sender_stops_the_loop() {
        let (sender, receiver) = mpsc::channel::<()>();
        drop(sender);

        assert!(matches!(
            wait_for_shutdown(&receiver, Duration::from_secs(60)),
            LoopControl::Stop
        ));
    }

    #[test]
    fn the_loop_continues_when_no_signal_arrives() {
        let (_sender, receiver) = mpsc::channel::<()>();

        assert!(matches!(
            wait_for_shutdown(&receiver, Duration::from_millis(10)),
            LoopControl::Continue
        ));
    }

    #[test]
    fn daemon_config_defaults_are_sensible() {
        let config = Config::default();
        assert_eq!(config.daemon.check_interval_secs, 60);
        assert!(config.notifications.enabled);
        assert_eq!(config.notifications.cooldown_secs, 300);
    }
}
