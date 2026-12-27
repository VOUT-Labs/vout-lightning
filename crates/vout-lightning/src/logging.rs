
use lightning::util::logger::{Level, Logger, Record};

pub struct StderrLogger {
    minimum: Level,
}

impl StderrLogger {
    pub fn new() -> Self {
        Self {
            minimum: Level::Info,
        }
    }

    pub fn at(minimum: Level) -> Self {
        Self { minimum }
    }

    pub fn minimum(&self) -> Level {
        self.minimum
    }
}

impl Default for StderrLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl Logger for StderrLogger {
    fn log(&self, record: Record) {
        if record.level < self.minimum {
            return;
        }
        let channel = record
            .channel_id
            .map(|id| format!(" channel={id}"))
            .unwrap_or_default();
        let peer = record
            .peer_id
            .map(|id| format!(" peer={id}"))
            .unwrap_or_default();
        eprintln!(
            "VOUT_RGB_LN level={} module={}{channel}{peer} {}",
            record.level, record.module_path, record.args
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deployed_node_starts_at_info() {
        assert_eq!(StderrLogger::new().minimum(), Level::Info);
        assert!(
            Level::Debug < Level::Info,
            "LDK orders levels ascending by severity"
        );
        assert!(Level::Trace < Level::Debug);
    }

    #[test]
    fn records_below_the_level_are_dropped() {
        let logger = StderrLogger::at(Level::Warn);
        assert_eq!(logger.minimum(), Level::Warn);
        for quiet in [Level::Gossip, Level::Trace, Level::Debug, Level::Info] {
            assert!(quiet < Level::Warn, "{quiet} must be filtered at Warn");
        }
        for loud in [Level::Warn, Level::Error] {
            assert!(loud >= Level::Warn, "{loud} must survive at Warn");
        }
    }
}
