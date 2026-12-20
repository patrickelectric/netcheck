use std::sync::OnceLock;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(version, about, author)]
pub struct Args {
    /// Run one round of every probe, print a report and exit
    #[arg(long)]
    pub once: bool,

    /// Print the --once report as JSON
    #[arg(long, requires = "once")]
    pub json: bool,

    /// Run the speed test, at launch in the TUI
    #[arg(long)]
    pub run_speedtest: bool,

    /// Custom download URL for the speed test, provider "custom"
    #[arg(long)]
    pub speed_url: Option<String>,

    /// Speed test providers, comma separated or repeated, "all" runs every one
    #[arg(long, value_delimiter = ',')]
    pub speed_provider: Vec<String>,

    /// Host or IP to also trace, ping and connect to, repeatable, the first one is traced
    #[arg(long)]
    pub target: Vec<String>,

    /// Interval between hop probes
    #[arg(long, default_value_t = 1000)]
    pub interval_ms: u64,

    /// Show the anomaly log in the text report
    #[arg(short, long)]
    pub verbose: bool,
}

pub fn args() -> &'static Args {
    static ARGS: OnceLock<Args> = OnceLock::new();
    ARGS.get_or_init(Args::parse)
}
