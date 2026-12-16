use std::collections::HashSet;
use crate::config::Config;
use crate::coolant::select_targets;
use crate::types::{ProcessMetrics, SystemMetrics};

#[derive(Default)]
pub struct CoolantGovernor {
    hot_streak: u32,
    handled: HashSet<sysinfo::Pid>,
}

impl CoolantGovernor {
    pub fn targets<'a>(
        &mut self,
        metrics: &'a SystemMetrics,
        config: &Config,
    ) -> Vec<&'a ProcessMetrics> {
        let alive: HashSet<sysinfo::Pid> = metrics
            .process_metrics
            .iter()
            .map(|process| process.pid)
            .collect();
        self.handled.retain(|pid| alive.contains(pid));

        let running_hot = config.coolant.enabled
            && config.coolant.auto_daemon
            && metrics
                .temperature
                .hottest_celsius()
                .is_some_and(|celsius| f64::from(celsius) > config.thresholds.temperature_celsius);
        if !running_hot {
            self.hot_streak = 0;
            return Vec::new();
        }

        self.hot_streak = self.hot_streak.saturating_add(1);
        if self.hot_streak < config.coolant.consecutive_checks.max(1) {
            return Vec::new();
        }

        let fresh: Vec<&ProcessMetrics> = select_targets(&metrics.process_metrics, &config.coolant)
            .into_iter()
            .filter(|process| !self.handled.contains(&process.pid))
            .collect();
        self.handled.extend(fresh.iter().map(|process| process.pid));
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TemperatureReading;
    use sysinfo::PidExt;

    fn auto_config(consecutive_checks: u32) -> Config {
        let mut config = Config::default();
        config.coolant.auto_daemon = true;
        config.coolant.consecutive_checks = consecutive_checks;
        config
    }

    fn metrics(celsius: f32, processes: &[(&str, u32, f32)]) -> SystemMetrics {
        let mut metrics = SystemMetrics::fixture(50.0, 40, 100);
        metrics.temperature.components.insert(
            "CPU".to_string(),
            TemperatureReading { celsius, fahrenheit: celsius * 9.0 / 5.0 + 32.0 },
        );
        metrics.process_metrics = processes
            .iter()
            .map(|(name, pid, cpu)| ProcessMetrics::fixture(name, *pid, *cpu, 0))
            .collect();
        metrics
    }

    fn pids(targets: &[&ProcessMetrics]) -> Vec<u32> {
        targets.iter().map(|process| process.pid.as_u32()).collect()
    }

    const HOT: f32 = 95.0;
    const COOL: f32 = 50.0;
    const BUSY: &[(&str, u32, f32)] = &[("encoder", 500, 90.0), ("indexer", 501, 60.0)];

    #[test]
    fn the_daemon_never_cools_unless_asked_to() {
        let mut governor = CoolantGovernor::default();
        let config = Config::default();
        let hot = metrics(HOT, BUSY);

        for _ in 0..10 {
            assert_eq!(pids(&governor.targets(&hot, &config)), Vec::<u32>::new());
        }
    }

    #[test]
    fn the_master_switch_disables_automatic_cooling() {
        let mut governor = CoolantGovernor::default();
        let mut config = auto_config(1);
        config.coolant.enabled = false;

        assert_eq!(pids(&governor.targets(&metrics(HOT, BUSY), &config)), Vec::<u32>::new());
    }

    #[test]
    fn cooling_waits_for_consecutive_hot_checks() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(3);
        let hot = metrics(HOT, BUSY);

        assert_eq!(
            [
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&hot, &config)),
            ],
            [vec![], vec![], vec![500, 501]]
        );
    }

    #[test]
    fn a_cool_check_resets_the_streak() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(3);
        let hot = metrics(HOT, BUSY);
        let cool = metrics(COOL, BUSY);

        assert_eq!(
            [
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&cool, &config)),
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&hot, &config)),
                pids(&governor.targets(&hot, &config)),
            ],
            [vec![], vec![], vec![], vec![], vec![], vec![500, 501]]
        );
    }

    #[test]
    fn a_process_is_only_cooled_once() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(1);
        let hot = metrics(HOT, BUSY);
        governor.targets(&hot, &config);

        assert_eq!(pids(&governor.targets(&hot, &config)), Vec::<u32>::new());
    }

    #[test]
    fn a_newly_busy_process_is_cooled_while_the_heat_lasts() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(1);
        governor.targets(&metrics(HOT, BUSY), &config);

        let with_newcomer = metrics(HOT, &[("encoder", 500, 90.0), ("indexer", 501, 60.0), ("render", 502, 95.0)]);

        assert_eq!(pids(&governor.targets(&with_newcomer, &config)), vec![502]);
    }

    #[test]
    fn a_reused_pid_counts_as_a_new_process() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(1);
        governor.targets(&metrics(HOT, BUSY), &config);
        governor.targets(&metrics(HOT, &[("indexer", 501, 60.0)]), &config);

        assert_eq!(pids(&governor.targets(&metrics(HOT, BUSY), &config)), vec![500]);
    }

    #[test]
    fn nothing_is_cooled_without_a_temperature_reading() {
        let mut governor = CoolantGovernor::default();
        let config = auto_config(1);
        let mut blind = metrics(HOT, BUSY);
        blind.temperature.components.clear();

        assert_eq!(pids(&governor.targets(&blind, &config)), Vec::<u32>::new());
    }
}
