use std::collections::HashMap;
use std::time::{SystemTime, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MetricsScope {
    Full,
    Summary,
    Light,
}

#[derive(Clone)]
pub struct TemperatureReading {
    pub celsius: f32,
    pub fahrenheit: f32,
}

pub struct TemperatureMetrics {
    pub cpu_temp: Option<TemperatureReading>,
    pub gpu_temp: Option<TemperatureReading>,
    pub components: HashMap<String, TemperatureReading>,
}

impl TemperatureMetrics {
    pub fn hottest_celsius(&self) -> Option<f32> {
        self.components
            .values()
            .chain(&self.cpu_temp)
            .chain(&self.gpu_temp)
            .map(|reading| reading.celsius)
            .reduce(f32::max)
    }
}

#[allow(dead_code)]
pub struct SystemMetrics {
    pub timestamp: Instant,
    pub cpu_usage: Vec<f32>,
    pub memory_usage: u64,
    pub memory_total: u64,
    pub swap_usage: u64,
    pub swap_total: u64,
    pub network_rx: u64,
    pub network_tx: u64,
    pub disk_usage: HashMap<String, DiskMetrics>,
    pub process_metrics: Vec<ProcessMetrics>,
    pub temp_files: TempFileMetrics,
    pub temperature: TemperatureMetrics,
}

impl SystemMetrics {
    pub fn average_cpu_percent(&self) -> f64 {
        if self.cpu_usage.is_empty() {
            return 0.0;
        }
        f64::from(self.cpu_usage.iter().sum::<f32>() / self.cpu_usage.len() as f32)
    }

    pub fn memory_percent(&self) -> f64 {
        if self.memory_total == 0 {
            return 0.0;
        }
        self.memory_usage as f64 / self.memory_total as f64 * 100.0
    }

    pub fn fullest_disk_percent(&self) -> Option<f64> {
        self.disk_usage
            .values()
            .filter(|disk| disk.total > 0)
            .map(|disk| disk.used as f64 / disk.total as f64 * 100.0)
            .reduce(f64::max)
    }
}

#[cfg(test)]
impl SystemMetrics {
    pub fn fixture(cpu_percent: f32, memory_usage: u64, memory_total: u64) -> Self {
        Self {
            timestamp: Instant::now(),
            cpu_usage: vec![cpu_percent],
            memory_usage,
            memory_total,
            swap_usage: 0,
            swap_total: 0,
            network_rx: 0,
            network_tx: 0,
            disk_usage: HashMap::new(),
            process_metrics: Vec::new(),
            temp_files: TempFileMetrics::default(),
            temperature: TemperatureMetrics {
                cpu_temp: None,
                gpu_temp: None,
                components: HashMap::new(),
            },
        }
    }
}

#[allow(dead_code)]
pub struct DiskMetrics {
    pub total: u64,
    pub used: u64,
    pub read_rate: f64,
    pub write_rate: f64,
}

#[allow(dead_code)]
pub struct ProcessMetrics {
    pub name: String,
    pub pid: sysinfo::Pid,
    pub cpu_usage: f32,
    pub memory_usage: u64,
    pub disk_usage: u64,
}

#[cfg(test)]
impl ProcessMetrics {
    pub fn fixture(name: &str, pid: u32, cpu_usage: f32, memory_usage: u64) -> Self {
        Self {
            name: name.to_string(),
            pid: sysinfo::Pid::from(pid as usize),
            cpu_usage,
            memory_usage,
            disk_usage: 0,
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct TempFileMetrics {
    pub total_size: u64,
    pub file_count: usize,
    pub files: Vec<TempFileInfo>,
    pub files_omitted: usize,
}

#[derive(Debug, PartialEq)]
pub struct TempFileInfo {
    pub path: String,
    pub size: u64,
    pub last_modified: Option<SystemTime>,
}

pub struct SecurityAnalysis {
    pub unusual_network_activity: Vec<String>,
    pub high_resource_usage: Vec<String>,
    pub zombie_processes: Vec<String>,
    pub swap_pressure: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub struct UsageTrend {
    pub average: f64,
    pub peak: f64,
    pub pattern: f64,
}

#[derive(Debug, PartialEq)]
pub struct NetworkTrend {
    pub rx_rate: f64,
    pub tx_rate: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(celsius: f32) -> TemperatureReading {
        TemperatureReading { celsius, fahrenheit: celsius * 9.0 / 5.0 + 32.0 }
    }

    fn disk(used: u64, total: u64) -> DiskMetrics {
        DiskMetrics { total, used, read_rate: 0.0, write_rate: 0.0 }
    }

    #[test]
    fn average_cpu_spans_every_core() {
        let mut metrics = SystemMetrics::fixture(10.0, 0, 100);
        metrics.cpu_usage = vec![10.0, 30.0, 50.0];

        assert_eq!(metrics.average_cpu_percent(), 30.0);
    }

    #[test]
    fn average_cpu_is_zero_without_cores() {
        let mut metrics = SystemMetrics::fixture(10.0, 0, 100);
        metrics.cpu_usage = Vec::new();

        assert_eq!(metrics.average_cpu_percent(), 0.0);
    }

    #[test]
    fn memory_percent_is_used_over_total() {
        assert_eq!(SystemMetrics::fixture(0.0, 85, 100).memory_percent(), 85.0);
    }

    #[test]
    fn memory_percent_is_zero_without_memory() {
        assert_eq!(SystemMetrics::fixture(0.0, 0, 0).memory_percent(), 0.0);
    }

    #[test]
    fn fullest_disk_ignores_disks_without_capacity() {
        let mut metrics = SystemMetrics::fixture(0.0, 0, 100);
        metrics.disk_usage.insert("/".to_string(), disk(500, 1000));
        metrics.disk_usage.insert("/data".to_string(), disk(950, 1000));
        metrics.disk_usage.insert("/dev".to_string(), disk(0, 0));

        assert_eq!(metrics.fullest_disk_percent(), Some(95.0));
    }

    #[test]
    fn fullest_disk_is_none_without_disks() {
        assert_eq!(SystemMetrics::fixture(0.0, 0, 100).fullest_disk_percent(), None);
    }

    #[test]
    fn hottest_reading_covers_components_and_named_sensors() {
        let mut temperature = TemperatureMetrics {
            cpu_temp: Some(reading(71.0)),
            gpu_temp: Some(reading(64.0)),
            components: HashMap::new(),
        };
        temperature.components.insert("battery".to_string(), reading(33.0));
        assert_eq!(temperature.hottest_celsius(), Some(71.0));

        temperature.components.insert("pACC".to_string(), reading(88.5));
        assert_eq!(temperature.hottest_celsius(), Some(88.5));
    }

    #[test]
    fn hottest_reading_is_none_without_sensors() {
        let temperature = TemperatureMetrics {
            cpu_temp: None,
            gpu_temp: None,
            components: HashMap::new(),
        };

        assert_eq!(temperature.hottest_celsius(), None);
    }
}
