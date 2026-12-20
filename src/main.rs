mod cli;
mod os;
mod probes;
mod report;
mod state;
mod ui;
mod verdict;

use probes::{connect, dns, extra, hops, link, speed};

const ONCE_SAMPLES: usize = 5;

async fn once(providers: Vec<speed::Provider>) -> anyhow::Result<()> {
    link::refresh().await;
    if state::probing() {
        let link = state::with(|state| state.link.clone());
        let hops = async {
            hops::discover().await;
            let targets = state::with(|state| state.targets.clone());
            for _ in 0..ONCE_SAMPLES {
                hops::sample(&targets).await;
            }
        };
        tokio::join!(
            hops,
            dns::round(&link),
            connect::round(),
            extra::round(&link)
        );
    }
    if cli::args().run_speedtest {
        speed::run(providers).await;
    }
    // A second read, the counters only mean something as growth
    link::refresh().await;

    let snapshot = state::snapshot();
    let verdict = verdict::evaluate(&snapshot);
    if cli::args().json {
        println!("{}", report::json(&snapshot, &verdict)?);
    } else {
        print!("{}", report::text(&snapshot, &verdict, cli::args().verbose));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let providers = speed::select(&cli::args().speed_provider, &speed::providers())?;
    if cli::args().once {
        return once(providers).await;
    }

    link::refresh().await;
    tokio::spawn(link::run());
    tokio::spawn(hops::discover());
    tokio::spawn(hops::run());
    tokio::spawn(dns::run());
    tokio::spawn(dns::system_run());
    tokio::spawn(connect::run());
    tokio::spawn(extra::run());
    if cli::args().run_speedtest {
        tokio::spawn(speed::run(providers.clone()));
    }
    tokio::task::spawn_blocking(move || ui::run(providers)).await?
}
