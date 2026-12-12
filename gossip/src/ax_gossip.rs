//! Pull compact Ax public-key pages over the existing gossip socket. The
//! signed frames are multiplexed outside CRDS. Only locally requested pages
//! consume download buffers. Each completed page still needs its Merkle
//! proof checked against the on-chain root before use.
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
        collections::{BTreeMap, HashMap},
        net::SocketAddr,
        time::{Duration, Instant},
    },
    wincode::{SchemaRead, SchemaWrite},
};

const PREFIX: [u8; 8] = *b"AGVAXG\0\x02";
const CHUNK_LEN: usize = 1024;
// A 16-slot page needs two chunks at 10,000 slots/epoch, three for
// longer Merkle paths. A pull has four missing-chunk bits per page.
const CHUNKS_PER_PAGE: u32 = 4;
const PAGES_PER_PULL: u32 = u64::BITS / CHUNKS_PER_PAGE;
const MAX_PAGE_LEN: usize = CHUNKS_PER_PAGE as usize * CHUNK_LEN;
// At most 1024 replies per 100ms gossip round across all peers.
const MAX_PULLS_PER_ROUND: usize = 16;
const MAX_QUEUED_PULLS: usize = 64;
const MAX_PULL_AGE_MS: u64 = 5_000;
// At most 2 MiB of page contents in flight. Completed pages leave the
// transport as soon as the caller polls them.
const MAX_DOWNLOADS: usize = 512;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, SchemaRead, SchemaWrite)]
struct Page {
    epoch: u64,
    index: u32,
    vote: Pubkey,
}

impl Page {
    fn window(self) -> (Self, u32) {
        let offset = self.index % PAGES_PER_PULL;
        let first = Self {
            index: self.index - offset,
            ..self
        };
        (first, offset * CHUNKS_PER_PAGE)
    }

    fn requested(self, missing: u64) -> impl Iterator<Item = (Self, u64)> {
        (0..PAGES_PER_PULL).filter_map(move |offset| {
            let bits = (missing >> (offset * CHUNKS_PER_PAGE)) & ((1 << CHUNKS_PER_PAGE) - 1);
            if bits == 0 {
                return None;
            }
            let index = self.index.checked_add(offset)?;
            Some((Self { index, ..self }, bits))
        })
    }
}

#[derive(SchemaRead, SchemaWrite)]
enum Message {
    Pull { wallclock: u64, missing: u64 },
    Chunk { index: u8, data: Vec<u8> },
}

#[derive(SchemaRead, SchemaWrite)]
struct Frame {
    prefix: [u8; 8],
    version: u16,
    from: Pubkey,
    page: Page,
    message: Message,
}

impl Frame {
    fn sign(key: &Keypair, version: u16, page: Page, message: Message) -> BytesPacket {
        let frame = Self {
            prefix: PREFIX,
            version,
            from: key.pubkey(),
            page,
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
    missing: u64,
    last_progress: Instant,
    requested_at: Option<Instant>,
}

impl Download {
    fn new(node: Pubkey, len: usize) -> Self {
        Self {
            node,
            data: vec![0; len],
            missing: (1 << len.div_ceil(CHUNK_LEN)) - 1,
            last_progress: Instant::now(),
            requested_at: None,
        }
    }

    fn accept(&mut self, from: Pubkey, index: u8, data: &[u8]) {
        let index = usize::from(index);
        if from != self.node
            || index >= CHUNKS_PER_PAGE as usize
            || self.missing & (1 << index) == 0
        {
            return;
        }
        let offset = index * CHUNK_LEN;
        if data.len() != CHUNK_LEN.min(self.data.len() - offset) {
            return;
        }
        self.data[offset..offset + data.len()].copy_from_slice(data);
        self.missing &= !(1 << index);
        self.last_progress = Instant::now();
    }
}

#[derive(Default)]
pub(crate) struct AxGossip {
    published: RwLock<HashMap<Page, Vec<BytesPacket>>>,
    // Prioritize earlier pages across voters when many are missing at startup.
    downloads: Mutex<BTreeMap<Page, Download>>,
    pulls: Mutex<HashMap<(SocketAddr, Page), u64>>,
}

impl ClusterInfo {
    /// Advertise one page from the local rolling window. Each chunk is
    /// signed only once, independent of the number of recipients.
    pub fn publish_ax_page(&self, vote: Pubkey, epoch: u64, page: u32, bytes: Vec<u8>) {
        if !(1..=MAX_PAGE_LEN).contains(&bytes.len()) {
            return;
        }
        let ax = self.ax_gossip.get_or_init(AxGossip::default);
        let page = Page {
            vote,
            epoch,
            index: page,
        };
        let key = self.keypair();
        let version = self.my_shred_version();
        let chunks = bytes
            .chunks(CHUNK_LEN)
            .enumerate()
            .map(|(index, data)| {
                Frame::sign(
                    &key,
                    version,
                    page,
                    Message::Chunk {
                        index: index as u8,
                        data: data.to_vec(),
                    },
                )
            })
            .collect();
        ax.published.write().insert(page, chunks);
    }

    /// Start or poll an asynchronous pull using the locally derived page
    /// length. Authenticate the returned bytes against the registered root.
    pub fn pull_ax_page(
        &self,
        node: Pubkey,
        vote: Pubkey,
        epoch: u64,
        page: u32,
        len: usize,
    ) -> Option<Vec<u8>> {
        let ax = self.ax_gossip.get_or_init(AxGossip::default);
        let page = Page {
            vote,
            epoch,
            index: page,
        };
        let mut downloads = ax.downloads.lock();
        if let Some(download) = downloads.get(&page) {
            if download.node == node && download.data.len() == len {
                if download.missing == 0 {
                    return downloads.remove(&page).map(|download| download.data);
                }
                return None;
            }
            downloads.remove(&page);
        }
        if !(1..=MAX_PAGE_LEN).contains(&len)
            || downloads.len() >= MAX_DOWNLOADS
            || self.ax_gossip_addr(&node).is_none()
        {
            return None;
        }
        downloads.insert(page, Download::new(node, len));
        None
    }

    /// Retain only the inclusive (epoch, page) range selected by the caller.
    /// Queued pulls are resolved against this pruned set at transmit time.
    pub fn prune_ax_pages(&self, first: (u64, u32), last: (u64, u32)) {
        if let Some(ax) = self.ax_gossip.get() {
            let in_window = |page: &Page| (first..=last).contains(&(page.epoch, page.index));
            ax.published.write().retain(|page, _| in_window(page));
            ax.downloads.lock().retain(|page, _| in_window(page));
        }
    }

    fn ax_gossip_addr(&self, node: &Pubkey) -> Option<SocketAddr> {
        self.lookup_contact_info(node, ContactInfo::gossip)?
            .filter(|addr| self.socket_addr_space().check(addr))
    }
}

impl AxGossip {
    /// Consume an Ax frame during parallel gossip packet verification.
    /// Reject malformed frames without passing them to the CRDS decoder.
    pub(crate) fn receive(&self, cluster: &ClusterInfo, packet: &BytesPacket) -> bool {
        let Some(bytes) = packet.data(..).filter(|bytes| bytes.starts_with(&PREFIX)) else {
            return false;
        };
        let Some(Frame {
            from,
            page,
            message,
            ..
        }) = Frame::verify(bytes, cluster.my_shred_version())
        else {
            return true;
        };
        match message {
            Message::Pull { wallclock, missing } => {
                let addr = packet.meta().socket_addr();
                // Answer only to the signed requester's gossip endpoint
                // already learned through CRDS and its ping/pong checks.
                if missing != 0
                    && page.index.is_multiple_of(PAGES_PER_PULL)
                    && timestamp().abs_diff(wallclock) <= MAX_PULL_AGE_MS
                    && cluster.ax_gossip_addr(&from) == Some(addr)
                {
                    let published = self.published.read();
                    if page
                        .requested(missing)
                        .any(|(p, _)| published.contains_key(&p))
                    {
                        let mut pulls = self.pulls.lock();
                        if pulls.len() < MAX_QUEUED_PULLS {
                            *pulls.entry((addr, page)).or_default() |= missing;
                        }
                    }
                }
            }
            Message::Chunk { index, data } => {
                if let Some(download) = self.downloads.lock().get_mut(&page) {
                    download.accept(from, index, &data);
                }
            }
        }
        true
    }

    fn requests(&self, cluster: &ClusterInfo, now: Instant) -> HashMap<(SocketAddr, Page), u64> {
        let mut downloads = self.downloads.lock();
        downloads.retain(|_, d| now.saturating_duration_since(d.last_progress) < DOWNLOAD_TIMEOUT);
        let mut requests = HashMap::new();
        // Send new requests before retries, and rotate retries oldest first
        // so unresponsive peers cannot monopolize the per-round budget.
        let mut due: Vec<_> = downloads
            .iter_mut()
            .filter(|(_, d)| {
                d.missing != 0
                    && d.requested_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= RETRY)
            })
            .collect();
        due.sort_by_key(|(_, d)| d.requested_at);
        for (&page, download) in due {
            let Some(addr) = cluster.ax_gossip_addr(&download.node) else {
                continue;
            };
            let (first, shift) = page.window();
            if requests.len() == MAX_PULLS_PER_ROUND && !requests.contains_key(&(addr, first)) {
                continue;
            }
            *requests.entry((addr, first)).or_default() |= download.missing << shift;
            download.requested_at = Some(now);
        }
        requests
    }

    pub(crate) fn transmit(&self, cluster: &ClusterInfo, batch: &mut BytesPacketBatch) {
        let key = cluster.keypair();
        let version = cluster.my_shred_version();
        for ((addr, page), missing) in self.requests(cluster, Instant::now()) {
            let message = Message::Pull {
                wallclock: timestamp(),
                missing,
            };
            let mut packet = Frame::sign(&key, version, page, message);
            packet.meta_mut().set_socket_addr(&addr);
            batch.push(packet);
        }
        // Leave overflow queued for the next round instead of making
        // peers retry an otherwise valid request.
        let pulls = self
            .pulls
            .lock()
            .extract_if(|_, _| true)
            .take(MAX_PULLS_PER_ROUND)
            .collect::<Vec<_>>();
        let published = self.published.read();
        for ((addr, first), missing) in pulls {
            for (page, bits) in first.requested(missing) {
                let Some(chunks) = published.get(&page) else {
                    continue;
                };
                for (index, packet) in chunks.iter().enumerate() {
                    if bits & (1 << index) != 0 {
                        let mut packet = packet.clone();
                        packet.meta_mut().set_socket_addr(&addr);
                        batch.push(packet);
                    }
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
    fn retry_only_missing_chunks_of_the_expected_page() {
        let (publisher, _a) = test_node();
        let (peer, _b) = test_node();
        peer.insert_info(publisher.my_contact_info());
        let page = Page {
            epoch: 1,
            index: 15,
            vote: Pubkey::new_unique(),
        };
        let node = publisher.id();
        let len = CHUNK_LEN + 13;
        let poll = || peer.pull_ax_page(node, page.vote, page.epoch, page.index, len);
        assert!(poll().is_none());
        let ax = peer.ax_gossip.get().unwrap();
        let now = Instant::now();
        let requests = ax.requests(&peer, now);
        let (&(_, first), &missing) = requests.iter().next().unwrap();
        assert_eq!(first.index, 0);
        assert_eq!(missing, 3 << 60);
        let receive = |key: &Keypair, page, index, data: Vec<u8>| {
            let packet = Frame::sign(
                key,
                peer.my_shred_version(),
                page,
                Message::Chunk { index, data },
            );
            assert!(ax.receive(&peer, &packet));
        };
        let key = publisher.keypair();
        // Cross-page/epoch substitution, wrong voter, signer, size and index.
        receive(&key, Page { index: 14, ..page }, 0, vec![1; CHUNK_LEN]);
        receive(&key, Page { epoch: 2, ..page }, 0, vec![1; CHUNK_LEN]);
        receive(
            &key,
            Page {
                vote: Pubkey::new_unique(),
                ..page
            },
            0,
            vec![1; CHUNK_LEN],
        );
        receive(&Keypair::new(), page, 0, vec![1; CHUNK_LEN]);
        receive(&key, page, 0, vec![1; CHUNK_LEN - 1]);
        receive(&key, page, u8::MAX, vec![]);
        receive(&key, page, 1, vec![2; 13]);
        receive(&key, page, 1, vec![3; 13]);
        assert!(poll().is_none());
        assert!(ax.requests(&peer, now + RETRY / 2).is_empty());
        let retry = ax.requests(&peer, now + RETRY);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry.values().next(), Some(&(1 << 60)));
        receive(&key, page, 0, vec![4; CHUNK_LEN]);
        assert!(ax.requests(&peer, now + RETRY * 2).is_empty());
        let data = poll().unwrap();
        assert_eq!(&data[..CHUNK_LEN], &[4; CHUNK_LEN]);
        assert_eq!(&data[CHUNK_LEN..], &[2; 13]);
        assert!(ax.downloads.lock().is_empty());
    }

    #[test]
    fn signatures_cover_page_coordinates_and_chunk_bytes() {
        let key = Keypair::new();
        let page = Page {
            vote: Pubkey::new_unique(),
            epoch: 2,
            index: 1,
        };
        let packet = Frame::sign(
            &key,
            7,
            page,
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
        let epoch_start = PREFIX.len() + 2 + 32;
        for pos in [
            epoch_start,
            epoch_start + 8,
            epoch_start + 12,
            bytes.len() - 65,
            bytes.len() - 1,
        ] {
            bytes[pos] ^= 1;
            assert!(Frame::verify(&bytes, 7).is_none());
            bytes[pos] ^= 1;
        }
    }

    #[test]
    fn boot_queues_each_page_once_even_if_a_round_is_full() {
        let (peer, _socket) = test_node();
        for _ in 0..4 {
            let (node, _socket) = test_node();
            peer.insert_info(node.my_contact_info());
            let vote = Pubkey::new_unique();
            // Deliberately unaligned to span 5 windows per peer.
            for i in 1..=64 {
                assert!(peer.pull_ax_page(node.id(), vote, 0, i, 2048).is_none());
            }
        }
        let ax = peer.ax_gossip.get().unwrap();
        let now = Instant::now();
        let first = ax.requests(&peer, now);
        let second = ax.requests(&peer, now + Duration::from_millis(100));
        assert_eq!(first.len(), MAX_PULLS_PER_ROUND);
        assert_eq!(second.len(), 4);
        assert!(
            ax.requests(&peer, now + Duration::from_millis(200))
                .is_empty()
        );
        let mut seen = std::collections::HashSet::new();
        for ((_, page), mask) in first.into_iter().chain(second) {
            for (p, bits) in page.requested(mask) {
                assert_eq!(bits, 3);
                assert!(seen.insert(p));
            }
        }
        assert_eq!(seen.len(), 256);
    }

    #[test]
    fn pruning_releases_inflight_pages_and_drops_queued_replies() {
        let (a, _a) = test_node();
        let (b, _b) = test_node();
        a.insert_info(b.my_contact_info());
        b.insert_info(a.my_contact_info());
        let vote = Pubkey::new_unique();
        for (epoch, page) in [(0, 623), (0, 624), (1, 0), (1, 1)] {
            a.publish_ax_page(vote, epoch, page, vec![1; 2048]);
            assert!(b.pull_ax_page(a.id(), vote, epoch, page, 2048).is_none());
        }
        assert!(
            b.pull_ax_page(a.id(), vote, 1, 2, MAX_PAGE_LEN + 1)
                .is_none()
        );
        let publisher = a.ax_gossip.get().unwrap();
        let downloader = b.ax_gossip.get().unwrap();
        assert_eq!(downloader.downloads.lock().len(), 4);
        let mut requests = BytesPacketBatch::new();
        downloader.transmit(&b, &mut requests);
        for request in requests.iter_mut() {
            request
                .meta_mut()
                .set_socket_addr(&b.my_contact_info().gossip().unwrap());
            assert!(publisher.receive(&a, request));
        }
        assert_eq!(publisher.pulls.lock().len(), 3);
        for node in [&a, &b] {
            node.prune_ax_pages((0, 624), (1, 0));
        }
        assert_eq!(publisher.published.read().len(), 2);
        assert_eq!(downloader.downloads.lock().len(), 2);
        let mut replies = BytesPacketBatch::new();
        publisher.transmit(&a, &mut replies);
        assert_eq!(replies.len(), 4);
        for reply in &replies {
            let frame = Frame::verify(reply.data(..).unwrap(), b.my_shred_version()).unwrap();
            assert!(matches!(
                (frame.page.epoch, frame.page.index),
                (0, 624) | (1, 0)
            ));
        }
    }

    #[test]
    fn replies_are_bounded_coalesced_and_sent_only_to_known_endpoints() {
        let (a, _a) = test_node();
        let (b, _b) = test_node();
        a.insert_info(b.my_contact_info());
        let vote = Pubkey::new_unique();
        a.publish_ax_page(vote, 0, 0, vec![1; 2048]);
        let publisher = a.ax_gossip.get().unwrap();
        let addr = b.my_contact_info().gossip().unwrap();
        let pull = |index, wallclock, addr| {
            let mut packet = Frame::sign(
                &b.keypair(),
                a.my_shred_version(),
                Page {
                    vote,
                    epoch: 0,
                    index,
                },
                Message::Pull {
                    wallclock,
                    missing: 1,
                },
            );
            packet.meta_mut().set_socket_addr(&addr);
            assert!(publisher.receive(&a, &packet));
        };
        pull(0, 0, addr);
        pull(0, timestamp(), a.my_contact_info().gossip().unwrap());
        assert!(publisher.pulls.lock().is_empty());
        for offset in 0..=MAX_PULLS_PER_ROUND {
            let index = offset as u32 * PAGES_PER_PULL;
            a.publish_ax_page(vote, 0, index, vec![1; 2048]);
            pull(index, timestamp(), addr);
            pull(index, timestamp(), addr);
        }
        let mut replies = BytesPacketBatch::new();
        publisher.transmit(&a, &mut replies);
        assert_eq!(replies.len(), MAX_PULLS_PER_ROUND);
        assert_eq!(publisher.pulls.lock().len(), 1);
        publisher.transmit(&a, &mut replies);
        assert_eq!(replies.len(), MAX_PULLS_PER_ROUND + 1);
        assert!(publisher.pulls.lock().is_empty());
        assert!(replies.iter().all(|p| p.meta().socket_addr() == addr));
    }

    #[test]
    fn pull_across_epoch_boundary_over_gossip_socket() {
        let (a, socket_a) = test_node();
        let (b, socket_b) = test_node();
        a.insert_info(b.my_contact_info());
        b.insert_info(a.my_contact_info());
        let vote = Pubkey::new_unique();
        let first = vec![7; 2 * CHUNK_LEN + 1];
        let second = vec![9; 2 * CHUNK_LEN];
        a.publish_ax_page(vote, 0, 624, first.clone());
        a.publish_ax_page(vote, 1, 0, second.clone());
        let exit = Arc::new(AtomicBool::new(false));
        let services = [(&a, socket_a), (&b, socket_b)].map(|(cluster, socket)| {
            GossipService::new(cluster, None, socket, None, None, true, None, exit.clone())
        });
        let mut current = None;
        let mut next = None;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) && (current.is_none() || next.is_none()) {
            current = current.or_else(|| b.pull_ax_page(a.id(), vote, 0, 624, first.len()));
            next = next.or_else(|| b.pull_ax_page(a.id(), vote, 1, 0, second.len()));
            sleep(Duration::from_millis(50));
        }
        exit.store(true, Ordering::Relaxed);
        for service in services {
            service.join().unwrap();
        }
        assert_eq!(current.as_deref(), Some(&first[..]));
        assert_eq!(next.as_deref(), Some(&second[..]));
    }
}
