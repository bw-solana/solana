#![allow(clippy::arithmetic_side_effects)]
//! Broadcast pre-signed transfers from the pq-tps example to one or two local TPUs.
//! Each input record counts once, even when sent to both validators. "submitted"
//! counts records queued by this process. "sent" counts records with at least one
//! QUIC acknowledgement, including "partial" deliveries to only one of two TPUs.
//! "failures" counts records with no acknowledgement. These transport counters
//! cannot establish that transactions passed verification or landed on chain.

use {
    anyhow::{Context, Result, anyhow, ensure},
    clap::Parser,
    futures::future::join_all,
    quinn::Connection,
    solana_keypair::read_keypair_file,
    solana_message::v2::MAX_TRANSACTION_SIZE,
    solana_streamer::nonblocking::testing_utilities::make_client_endpoint_with_local_addr,
    solana_time_utils::timestamp,
    std::{
        fs::File,
        io::{BufRead, BufReader, Read},
        iter::repeat_n,
        net::Ipv4Addr,
        path::PathBuf,
        sync::Arc,
        time::Duration,
    },
    tokio::{
        task::JoinSet,
        time::{Instant, sleep_until, timeout, timeout_at},
    },
};

const SECOND: Duration = Duration::from_secs(1);
const MAX_PENDING: usize = 512;

/// Send to loopback TPU QUIC ports using disposable local validator identities.
#[derive(Parser)]
struct Args {
    /// u32 little-endian length followed by wire bytes, repeated.
    file: PathBuf,
    /// TPS (0 for unrestricted) or a ramp like 5000x5,10000x5,20000x6.
    rate: String,
    tpu_port_1: u16,
    identity_2_json: PathBuf,
    #[arg(requires = "identity_1_json")]
    tpu_port_2: Option<u16>,
    #[arg(requires = "tpu_port_2")]
    identity_1_json: Option<PathBuf>,
    /// Number of records to skip.
    #[arg(long, default_value_t = 0)]
    start: u64,
    /// Maximum number of records to submit.
    #[arg(long, default_value_t = u64::MAX)]
    count: u64,
}

fn schedule(s: &str) -> Result<Vec<(u64, usize)>> {
    if let Ok(rate) = s.parse() {
        return Ok(vec![(rate, usize::MAX)]);
    }
    s.split(',')
        .map(|part| {
            let (rate, seconds) = part.split_once('x').context("expected TPSxSECONDS")?;
            let seconds = seconds.parse()?;
            ensure!(seconds > 0, "duration must be positive");
            Ok((rate.parse()?, seconds))
        })
        .collect()
}

fn wire_size(input: &mut impl BufRead) -> Result<Option<usize>> {
    if input.fill_buf()?.is_empty() {
        return Ok(None);
    }
    let mut len = [0; 4];
    input.read_exact(&mut len).context("incomplete length")?;
    let n = u32::from_le_bytes(len) as usize;
    ensure!(
        (1..=MAX_TRANSACTION_SIZE).contains(&n),
        "invalid wire size {n}"
    );
    Ok(Some(n))
}

async fn send(conn: &Connection, wire: &[u8]) -> Result<()> {
    timeout(3 * SECOND, async {
        let mut stream = conn.open_uni().await?;
        stream.write_all(wire).await?;
        stream.finish()?;
        if let Some(code) = stream.stopped().await? {
            return Err(anyhow!("peer stopped stream ({code})"));
        }
        Ok(())
    })
    .await
    .context("QUIC stream timeout")?
}

#[derive(Default, Clone, Copy)]
struct Counts {
    submitted: u64,
    sent: u64,
    partial: u64,
    failures: u64,
}

impl Counts {
    fn observe(&mut self, replies: Vec<Result<()>>) {
        let acked = replies.iter().filter(|r| r.is_ok()).count();
        if acked < replies.len() && self.failures + self.partial < 3 {
            eprintln!("QUIC delivery error: {replies:?}");
        }
        if acked == 0 {
            self.failures += 1;
        } else {
            self.sent += 1;
            self.partial += u64::from(acked < replies.len());
        }
    }

    fn log(self, event: &str, start: u64, prev: Self, rate: Option<u64>) {
        let end = timestamp();
        println!(
            r#"{{"event":"{event}","start_unix_ms":{start},"unix_ms":{end},"elapsed_ms":{},"rate":{},"submitted":{},"sent":{},"partial":{},"failures":{},"in_flight":{}}}"#,
            end.saturating_sub(start),
            rate.map_or_else(|| "null".to_owned(), |r| r.to_string()),
            self.submitted - prev.submitted,
            self.sent - prev.sent,
            self.partial - prev.partial,
            self.failures - prev.failures,
            self.submitted - self.sent - self.failures,
        );
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let plan = schedule(&args.rate)?;
    let mut input = BufReader::with_capacity(1 << 20, File::open(args.file)?);
    for _ in 0..args.start {
        let n = wire_size(&mut input)?.context("--start past EOF")?;
        input.seek_relative(n as i64)?;
    }
    let mut peers = Vec::new();
    let second = args.tpu_port_2.zip(args.identity_1_json);
    for (port, file) in [(args.tpu_port_1, args.identity_2_json)]
        .into_iter()
        .chain(second)
    {
        let identity =
            read_keypair_file(&file).map_err(|e| anyhow!("cannot read {file:?}: {e}"))?;
        let addr = (Ipv4Addr::LOCALHOST, port).into();
        let connect = make_client_endpoint_with_local_addr(
            &addr,
            (Ipv4Addr::LOCALHOST, 0).into(),
            Some(&identity),
        );
        peers.push(
            timeout(5 * SECOND, connect)
                .await
                .context("QUIC handshake timeout")??,
        );
    }
    let peers = Arc::new(peers);
    let mut pending = JoinSet::new();
    let mut totals = Counts::default();
    let begin = timestamp();
    let mut tick = Instant::now();
    for rate in plan
        .into_iter()
        .flat_map(|(rate, secs)| repeat_n(rate, secs))
    {
        let before = totals;
        let start_ms = timestamp();
        let end = tick + SECOND;
        let mut done = false;
        while Instant::now() < end {
            while let Some(result) = pending.try_join_next() {
                totals.observe(result?);
            }
            let dispatched = totals.submitted - before.submitted;
            if rate != 0 && dispatched >= rate {
                sleep_until(end).await;
                break;
            }
            if totals.submitted >= args.count {
                done = true;
                break;
            }
            // Pace in 2 ms slices. Never carry a deficit into the next second.
            if rate != 0 {
                let due_ms = (u128::from(dispatched) * 1000 / u128::from(rate)) as u64;
                let due = tick + Duration::from_millis(due_ms / 2 * 2);
                if due > Instant::now() {
                    sleep_until(due).await;
                    continue;
                }
            }
            if pending.len() >= MAX_PENDING {
                let Ok(Some(result)) = timeout_at(end, pending.join_next()).await else {
                    break;
                };
                totals.observe(result?);
                continue;
            }
            let Some(n) = wire_size(&mut input)? else {
                done = true;
                break;
            };
            let mut wire = vec![0; n];
            input
                .read_exact(&mut wire)
                .context("truncated transaction")?;
            let peers = peers.clone();
            pending
                .spawn(async move { join_all(peers.iter().map(|conn| send(conn, &wire))).await });
            totals.submitted += 1;
        }
        while let Some(result) = pending.try_join_next() {
            totals.observe(result?);
        }
        if !done || before.submitted != totals.submitted {
            totals.log("second", start_ms, before, Some(rate));
        }
        if done {
            break;
        }
        tick = end;
    }
    while let Some(result) = pending.join_next().await {
        totals.observe(result?);
    }
    totals.log("summary", begin, Counts::default(), None);
    ensure!(totals.submitted > 0, "no input transactions");
    ensure!(
        totals.failures == 0,
        "{} records had no QUIC ACK",
        totals.failures
    );
    Ok(())
}
