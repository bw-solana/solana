//! Pull Ax epoch tables over the existing gossip socket. The gossip service
//! multiplexes these packets by a versioned prefix outside the CRDS protocol.
//! A table has thousands of packets. Keeping them out of CRDS avoids flooding
//! ordinary gossip and its bloom filters. The caller authenticates the complete
//! table against the on-chain root before installing any key.
use {
    crate::{cluster_info::ClusterInfo, contact_info::ContactInfo},
    parking_lot::{Mutex, RwLock},
    solana_keypair::Keypair,
    solana_perf::packet::{BytesPacket, BytesPacketBatch, Meta, PACKET_DATA_SIZE, PacketConfig},
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_time_utils::timestamp,
    std::{
        collections::HashMap,
        net::SocketAddr,
        time::{Duration, Instant},
    },
    wincode::{SchemaRead, SchemaWrite},
};

const PREFIX: [u8; 8] = *b"AGVAXG\0\x01";
const CHUNK_LEN: usize = 1024;
const WINDOW: usize = u64::BITS as usize;
// At most 1024 replies per 100ms gossip round across all peers.
const MAX_WINDOWS_PER_ROUND: usize = 16;
const MAX_QUEUED_PULLS: usize = 64;
const MAX_PULL_AGE_MS: u64 = 5_000;
const MAX_DOWNLOADS: usize = 8;
const MAX_DOWNLOAD_BYTES: usize = 512 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Eq, PartialEq, Hash, SchemaRead, SchemaWrite)]
struct Table {
    vote: Pubkey,
    epoch: u64,
}

#[derive(SchemaRead, SchemaWrite)]
enum Message {
    Pull {
        wallclock: u64,
        window: u32,
        missing: u64,
    },
    Chunk {
        index: u32,
        data: Vec<u8>,
    },
}

#[derive(SchemaRead, SchemaWrite)]
struct Frame {
    prefix: [u8; 8],
    version: u16,
    from: Pubkey,
    table: Table,
    message: Message,
}

impl Frame {
    fn sign(key: &Keypair, version: u16, table: Table, message: Message) -> BytesPacket {
        let frame = Self {
            prefix: PREFIX,
            version,
            from: key.pubkey(),
            table,
            message,
        };
        let mut bytes = wincode::serialize(&frame).expect("serialize an Ax gossip frame");
        let signature = key.sign_message(&bytes);
        bytes.extend_from_slice(signature.as_ref());
        assert!(bytes.len() <= PACKET_DATA_SIZE);
        let mut meta = Meta::default();
        meta.size = bytes.len();
        BytesPacket::new(bytes.into(), meta)
    }

    fn verify(bytes: &[u8], version: u16) -> Option<Self> {
        let (message, signature) = bytes.split_last_chunk::<64>()?;
        let frame =
            wincode::config::deserialize_exact::<Self, PacketConfig>(message, PacketConfig::new())
                .ok()?;
        (frame.prefix == PREFIX
            && frame.version == version
            && Signature::from(*signature).verify(frame.from.as_ref(), message))
        .then_some(frame)
    }
}

struct Download {
    node: Pubkey,
    data: Vec<u8>,
    // One bit per missing chunk. A pull asks for up to 64 at once.
    missing: Vec<u64>,
    cursor: usize,
    last_progress: Instant,
}

impl Download {
    fn new(node: Pubkey, len: usize) -> Self {
        let chunks = len.div_ceil(CHUNK_LEN);
        let missing = (0..chunks)
            .step_by(WINDOW)
            .map(|start| u64::MAX >> WINDOW.saturating_sub(chunks - start))
            .collect();
        Self {
            node,
            data: vec![0; len],
            missing,
            cursor: 0,
            last_progress: Instant::now(),
        }
    }

    fn accept(&mut self, from: Pubkey, index: usize, data: &[u8]) {
        let Some(missing) = self.missing.get_mut(index / WINDOW) else {
            return;
        };
        let bit = 1 << (index % WINDOW);
        let offset = index * CHUNK_LEN;
        if from != self.node
            || *missing & bit == 0
            || data.len() != CHUNK_LEN.min(self.data.len().saturating_sub(offset))
        {
            return;
        }
        self.data[offset..offset + data.len()].copy_from_slice(data);
        *missing &= !bit;
        self.last_progress = Instant::now();
    }

    fn requests(&mut self, limit: usize) -> impl Iterator<Item = Message> + '_ {
        (0..self.missing.len())
            .filter_map(move |_| {
                let index = self.cursor;
                self.cursor = (index + 1) % self.missing.len();
                let missing = self.missing[index];
                (missing != 0).then(|| Message::Pull {
                    wallclock: timestamp(),
                    window: index as u32,
                    missing,
                })
            })
            .take(limit)
    }
}

struct Pull {
    addr: SocketAddr,
    table: Table,
    window: u32,
    missing: u64,
}

#[derive(Default)]
pub(crate) struct AxGossip {
    published: RwLock<HashMap<Table, Vec<BytesPacket>>>,
    downloads: Mutex<HashMap<Table, Download>>,
    pulls: Mutex<Vec<Pull>>,
}

impl ClusterInfo {
    /// Advertise a local public table for other validators to pull. Each
    /// chunk is signed only once, independent of the number of recipients.
    pub fn publish_ax_table(&self, vote: Pubkey, epoch: u64, bytes: Vec<u8>) {
        let ax = self.ax_gossip.get_or_init(AxGossip::default);
        let table = Table { vote, epoch };
        let key = self.keypair();
        let version = self.my_shred_version();
        let chunks = bytes
            .chunks(CHUNK_LEN)
            .enumerate()
            .map(|(index, data)| {
                Frame::sign(
                    &key,
                    version,
                    table,
                    Message::Chunk {
                        index: index as u32,
                        data: data.to_vec(),
                    },
                )
            })
            .collect();
        ax.published.write().insert(table, chunks);
    }

    /// Start or poll an asynchronous pull. Only local requests allocate
    /// buffers, using the table size derived from the epoch schedule. The
    /// returned bytes still require verification against the registered root.
    pub fn pull_ax_table(
        &self,
        node: Pubkey,
        vote: Pubkey,
        epoch: u64,
        len: usize,
    ) -> Option<Vec<u8>> {
        let ax = self.ax_gossip.get_or_init(AxGossip::default);
        let table = Table { vote, epoch };
        let mut downloads = ax.downloads.lock();
        if let Some(download) = downloads.get(&table) {
            if download.node == node && download.data.len() == len {
                if download.missing.iter().all(|mask| *mask == 0) {
                    return downloads.remove(&table).map(|download| download.data);
                }
                return None;
            }
            downloads.remove(&table);
        }
        if len == 0
            || downloads.len() >= MAX_DOWNLOADS
            || len > MAX_DOWNLOAD_BYTES - downloads.values().map(|d| d.data.len()).sum::<usize>()
            || self.ax_gossip_addr(&node).is_none()
        {
            return None;
        }
        downloads.insert(table, Download::new(node, len));
        None
    }

    /// Keep recent and upcoming epochs available during transitions.
    pub fn prune_ax_tables(&self, first_epoch: u64) {
        if let Some(ax) = self.ax_gossip.get() {
            ax.published
                .write()
                .retain(|table, _| table.epoch >= first_epoch);
            ax.downloads
                .lock()
                .retain(|table, _| table.epoch >= first_epoch);
        }
    }

    fn ax_gossip_addr(&self, node: &Pubkey) -> Option<SocketAddr> {
        self.lookup_contact_info(node, ContactInfo::gossip)?
            .filter(|addr| self.socket_addr_space().check(addr))
    }
}

impl AxGossip {
    /// Consume an Ax frame as part of parallel gossip packet verification.
    /// Reject malformed frames without passing them to the CRDS decoder.
    pub(crate) fn receive(&self, cluster: &ClusterInfo, packet: &BytesPacket) -> bool {
        let Some(bytes) = packet.data(..).filter(|bytes| bytes.starts_with(&PREFIX)) else {
            return false;
        };
        let Some(Frame {
            from,
            table,
            message,
            ..
        }) = Frame::verify(bytes, cluster.my_shred_version())
        else {
            return true;
        };
        match message {
            Message::Pull {
                wallclock,
                window,
                missing,
            } => {
                let addr = packet.meta().socket_addr();
                // Answer only to the signed requester's gossip endpoint
                // already learned through CRDS and its ping/pong checks.
                if missing != 0
                    && timestamp().abs_diff(wallclock) <= MAX_PULL_AGE_MS
                    && self.published.read().contains_key(&table)
                    && cluster.ax_gossip_addr(&from) == Some(addr)
                {
                    let mut pulls = self.pulls.lock();
                    if pulls.len() < MAX_QUEUED_PULLS {
                        pulls.push(Pull {
                            addr,
                            table,
                            window,
                            missing,
                        });
                    }
                }
            }
            Message::Chunk { index, data } => {
                if let Some(download) = self.downloads.lock().get_mut(&table) {
                    download.accept(from, index as usize, &data);
                }
            }
        }
        true
    }

    pub(crate) fn transmit(&self, cluster: &ClusterInfo, batch: &mut BytesPacketBatch) {
        let mut downloads = self.downloads.lock();
        downloads.retain(|_, download| download.last_progress.elapsed() < DOWNLOAD_TIMEOUT);
        let limit = MAX_WINDOWS_PER_ROUND / downloads.len().max(1);
        for (&table, download) in downloads.iter_mut() {
            if let Some(addr) = cluster.ax_gossip_addr(&download.node) {
                let key = cluster.keypair();
                let version = cluster.my_shred_version();
                for message in download.requests(limit) {
                    let mut packet = Frame::sign(&key, version, table, message);
                    packet.meta_mut().set_socket_addr(&addr);
                    batch.push(packet);
                }
            }
        }
        drop(downloads);

        let pulls = std::mem::take(&mut *self.pulls.lock());
        let published = self.published.read();
        for Pull {
            addr,
            table,
            window,
            missing,
        } in pulls.into_iter().take(MAX_WINDOWS_PER_ROUND)
        {
            let Some(chunks) = published.get(&table) else {
                continue;
            };
            let Some(start) = (window as usize).checked_mul(WINDOW) else {
                continue;
            };
            let Some(slice) = chunks.get(start..) else {
                continue;
            };
            for (index, packet) in slice.iter().take(WINDOW).enumerate() {
                if missing & (1 << index) != 0 {
                    let mut packet = packet.clone();
                    packet.meta_mut().set_socket_addr(&addr);
                    batch.push(packet);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::gossip_service::GossipService,
        solana_net_utils::{SocketAddrSpace, sockets::bind_to_localhost_unique},
        std::{
            net::UdpSocket,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            thread::sleep,
        },
    };

    #[test]
    fn missing_windows_retry_individual_chunks() {
        let node = Pubkey::new_unique();
        let len = CHUNK_LEN * WINDOW + 13;
        let mut download = Download::new(node, len);
        assert_eq!(download.missing, [u64::MAX, 1]);
        // Only the expected sender, index and exact length can clear a bit.
        download.accept(Pubkey::new_unique(), 0, &[2; CHUNK_LEN]);
        download.accept(node, WINDOW, &[3; 12]);
        download.accept(node, WINDOW + 1, &[]);
        download.accept(node, u32::MAX as usize, &[]);
        assert_eq!(download.missing, [u64::MAX, 1]);
        for index in (0..WINDOW).rev().filter(|index| *index != 13) {
            download.accept(node, index, &[4; CHUNK_LEN]);
        }
        download.accept(node, WINDOW, &[5; 13]);
        download.accept(node, WINDOW, &[6; 13]);
        let requests = download.requests(4).collect::<Vec<_>>();
        assert!(
            matches!(requests.as_slice(), [Message::Pull { window: 0, missing, .. }] if *missing == 1 << 13)
        );
        download.accept(node, 13, &[4; CHUNK_LEN]);
        assert_eq!(download.requests(4).count(), 0);
        assert_eq!(
            &download.data[..CHUNK_LEN * WINDOW],
            &[4; CHUNK_LEN * WINDOW]
        );
        assert_eq!(&download.data[CHUNK_LEN * WINDOW..], &[5; 13]);
    }

    #[test]
    fn signatures_cover_table_and_chunk_bytes() {
        let key = Keypair::new();
        let table = Table {
            vote: Pubkey::new_unique(),
            epoch: 2,
        };
        let packet = Frame::sign(
            &key,
            7,
            table,
            Message::Chunk {
                index: 0,
                data: vec![6; CHUNK_LEN],
            },
        );
        let mut bytes = packet.data(..).unwrap().to_vec();
        assert!(bytes.len() <= PACKET_DATA_SIZE);
        assert!(Frame::verify(&bytes, 7).is_some());
        assert!(Frame::verify(&bytes, 8).is_none());
        assert!(Frame::verify(&bytes[..100], 7).is_none());
        for pos in [PREFIX.len() + 2 + 32, bytes.len() - 65, bytes.len() - 1] {
            bytes[pos] ^= 1;
            assert!(Frame::verify(&bytes, 7).is_none());
            bytes[pos] ^= 1;
        }
    }

    fn test_node() -> (Arc<ClusterInfo>, UdpSocket) {
        let socket = bind_to_localhost_unique().unwrap();
        let key = Arc::new(Keypair::new());
        let mut info = ContactInfo::new_localhost(&key.pubkey(), timestamp());
        info.set_gossip(socket.local_addr().unwrap()).unwrap();
        (
            Arc::new(ClusterInfo::new(info, key, SocketAddrSpace::Unspecified)),
            socket,
        )
    }

    #[test]
    fn pull_current_and_next_epoch_over_gossip_socket() {
        let (a, socket_a) = test_node();
        let (b, socket_b) = test_node();
        a.insert_info(b.my_contact_info());
        b.insert_info(a.my_contact_info());
        let vote = Pubkey::new_unique();
        let first = vec![7; 4 * CHUNK_LEN + 1];
        let second = vec![9; 3 * CHUNK_LEN];
        a.publish_ax_table(vote, 0, first.clone());
        a.publish_ax_table(vote, 1, second.clone());
        let exit = Arc::new(AtomicBool::new(false));
        let services = [(&a, socket_a), (&b, socket_b)].map(|(cluster, socket)| {
            GossipService::new(cluster, None, socket, None, None, true, None, exit.clone())
        });
        let mut current = None;
        let mut next = None;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) && (current.is_none() || next.is_none()) {
            current = current.or_else(|| b.pull_ax_table(a.id(), vote, 0, first.len()));
            next = next.or_else(|| b.pull_ax_table(a.id(), vote, 1, second.len()));
            sleep(Duration::from_millis(50));
        }
        exit.store(true, Ordering::Relaxed);
        for service in services {
            service.join().unwrap();
        }
        assert_eq!(current.as_deref(), Some(&first[..]));
        assert_eq!(next.as_deref(), Some(&second[..]));
        a.prune_ax_tables(1);
        let state = a.ax_gossip.get().unwrap();
        assert_eq!(state.published.read().len(), 1);
        assert!(
            state
                .published
                .read()
                .contains_key(&Table { vote, epoch: 1 })
        );
    }
}
