//! Local vote and approval tallies for Quantumglow Votor.

use {
    crate::event::FinalizationType,
    agave_votor_messages::{
        ax::AxMessage, consensus_message::Block, finalized_slot::FinalizedSlot,
    },
    solana_clock::Slot,
    std::collections::{BTreeMap, HashMap, HashSet},
};

#[derive(Default)]
pub(crate) struct AxPool {
    slots: BTreeMap<Slot, SlotTally>,
    highest_finalized: Option<(Block, FinalizationType)>,
}

#[derive(Default)]
pub(crate) struct AxUpdate {
    pub approval: Option<AxMessage>,
    pub weak_notar: Option<Block>,
    pub weak_notar_fallback: Option<Block>,
    pub strong_parent: Option<Block>,
    pub strong_skip: Option<Slot>,
    pub finalized: Option<(Block, FinalizationType)>,
    // The total stake for the primary vote's exact message, for the safe-to-vote counters.
    pub primary_vote_stake: Option<u64>,
}

#[derive(Default)]
struct StakeTally {
    ranks: HashSet<u16>,
    stake: u64,
}

impl StakeTally {
    fn add(&mut self, rank: u16, stake: u64) {
        if self.ranks.insert(rank) {
            self.stake = self.stake.saturating_add(stake);
        }
    }

    fn meets(&self, fifths: u128, total_stake: u64) -> bool {
        u128::from(self.stake) * 5 >= u128::from(total_stake).saturating_mul(fifths)
    }
}

#[derive(Default)]
struct CertificateLevels {
    weak: bool,
    strong: bool,
}

impl CertificateLevels {
    /// Returns which of the weak and strong certificates were newly recorded.
    fn observe(
        &mut self,
        votes: &StakeTally,
        approvals: &StakeTally,
        total_stake: u64,
    ) -> (bool, bool) {
        let weak = !self.weak && (votes.meets(3, total_stake) || approvals.meets(1, total_stake));
        let strong = !self.strong && approvals.meets(3, total_stake);
        self.weak |= weak;
        self.strong |= strong;
        (weak, strong)
    }
}

#[derive(Default)]
struct BlockTally {
    notar_votes: StakeTally,
    fallback_votes: StakeTally,
    notar_approvals: StakeTally,
    fallback_approvals: StakeTally,
    notar: CertificateLevels,
    fallback: CertificateLevels,
    finalization: Option<FinalizationType>,
}

#[derive(Default)]
struct RankMessages {
    primary_vote: bool,
    notar_fallback_ordinals: u8,
    notar_approval: bool,
    fallback_approval_ordinals: u8,
}

impl RankMessages {
    fn accept(&mut self, message: AxMessage, ordinal: u8) -> bool {
        match message {
            AxMessage::Notar(_) | AxMessage::Skip(_) => {
                !std::mem::replace(&mut self.primary_vote, true)
            }
            AxMessage::NotarApproval(_) => !std::mem::replace(&mut self.notar_approval, true),
            AxMessage::NotarFallback(_) if ordinal < 3 => {
                Self::assign_ordinal(&mut self.notar_fallback_ordinals, ordinal)
            }
            AxMessage::NotarFallbackApproval(_) if ordinal < 4 => {
                Self::assign_ordinal(&mut self.fallback_approval_ordinals, ordinal)
            }
            AxMessage::NotarFallback(_) | AxMessage::NotarFallbackApproval(_) => false,
            // Slot-only messages are already deduplicated by their respective stake tally.
            AxMessage::Finalize(_) | AxMessage::SkipFallback(_) | AxMessage::SkipApproval(_) => {
                true
            }
        }
    }

    fn assign_ordinal(used: &mut u8, ordinal: u8) -> bool {
        let mask = 1 << ordinal;
        let is_new = *used & mask == 0;
        *used |= mask;
        is_new
    }
}

#[derive(Default)]
struct SlotTally {
    total_stake: u64,
    messages: HashMap<u16, RankMessages>,
    blocks: HashMap<Block, BlockTally>,
    weak_notarized_block: Option<Block>,
    skip_votes: StakeTally,
    primary_skip_votes: StakeTally,
    skip_approvals: StakeTally,
    skip: CertificateLevels,
    final_votes: StakeTally,
}

impl SlotTally {
    fn observe(&mut self, message: AxMessage, rank: u16, ordinal: u8, stake: u64) -> AxUpdate {
        let mut update = AxUpdate::default();
        if !self
            .messages
            .entry(rank)
            .or_default()
            .accept(message, ordinal)
        {
            return update;
        }

        if let Some(block) = message.block() {
            let tally = self.blocks.entry(block).or_default();
            match message {
                AxMessage::Notar(_) => {
                    tally.notar_votes.add(rank, stake);
                    tally.fallback_votes.add(rank, stake);
                    update.primary_vote_stake = Some(tally.notar_votes.stake);
                }
                AxMessage::NotarFallback(_) => tally.fallback_votes.add(rank, stake),
                AxMessage::NotarApproval(_) => {
                    tally.notar_approvals.add(rank, stake);
                    tally.fallback_approvals.add(rank, stake);
                }
                AxMessage::NotarFallbackApproval(_) => tally.fallback_approvals.add(rank, stake),
                _ => unreachable!("the message has a block"),
            }

            let (weak_notar, _) =
                tally
                    .notar
                    .observe(&tally.notar_votes, &tally.notar_approvals, self.total_stake);
            let (weak_fallback, strong_fallback) = tally.fallback.observe(
                &tally.fallback_votes,
                &tally.fallback_approvals,
                self.total_stake,
            );
            if weak_notar {
                self.weak_notarized_block = Some(block);
                update.weak_notar = Some(block);
                update.approval = Some(AxMessage::NotarApproval(block));
            } else if weak_fallback {
                update.weak_notar_fallback = Some(block);
                update.approval = Some(AxMessage::NotarFallbackApproval(block));
            }
            update.strong_parent = strong_fallback.then_some(block);
            update.finalized = tally
                .observe_finalization(
                    self.final_votes.meets(3, self.total_stake),
                    self.total_stake,
                )
                .map(|kind| (block, kind));
            return update;
        }

        let slot = message.slot();
        match message {
            AxMessage::Finalize(_) => {
                self.final_votes.add(rank, stake);
                if let Some(block) = self.weak_notarized_block {
                    let tally = self.blocks.get_mut(&block).expect("recorded weak notar");
                    update.finalized = tally
                        .observe_finalization(
                            self.final_votes.meets(3, self.total_stake),
                            self.total_stake,
                        )
                        .map(|kind| (block, kind));
                }
                return update;
            }
            AxMessage::Skip(_) => {
                self.primary_skip_votes.add(rank, stake);
                self.skip_votes.add(rank, stake);
                update.primary_vote_stake = Some(self.primary_skip_votes.stake);
            }
            AxMessage::SkipFallback(_) => self.skip_votes.add(rank, stake),
            AxMessage::SkipApproval(_) => self.skip_approvals.add(rank, stake),
            _ => unreachable!("the message contains only a slot"),
        }

        let (weak_skip, strong_skip) =
            self.skip
                .observe(&self.skip_votes, &self.skip_approvals, self.total_stake);
        update.approval = weak_skip.then_some(AxMessage::SkipApproval(slot));
        update.strong_skip = strong_skip.then_some(slot);
        update
    }
}

impl BlockTally {
    fn observe_finalization(
        &mut self,
        has_finalize_votes: bool,
        total_stake: u64,
    ) -> Option<FinalizationType> {
        let observed = match self.finalization {
            Some(FinalizationType::Fast) => return None,
            _ if self.notar_votes.meets(4, total_stake) => FinalizationType::Fast,
            None if self.notar.weak && has_finalize_votes => FinalizationType::Slow,
            _ => return None,
        };
        self.finalization = Some(observed);
        Some(observed)
    }
}

impl AxPool {
    pub(crate) fn add(
        &mut self,
        message: AxMessage,
        rank: u16,
        ordinal: u8,
        stake: u64,
        total_stake: u64,
    ) -> AxUpdate {
        if stake == 0 || stake > total_stake {
            return AxUpdate::default();
        }
        let tally = self
            .slots
            .entry(message.slot())
            .or_insert_with(|| SlotTally {
                total_stake,
                ..SlotTally::default()
            });
        if tally.total_stake != total_stake {
            return AxUpdate::default();
        }

        let update = tally.observe(message, rank, ordinal, stake);
        if let Some((block, kind)) = update.finalized
            && self
                .highest_finalized_slot()
                .is_none_or(|previous| previous < Self::finalized_slot(block, kind))
        {
            self.highest_finalized = Some((block, kind));
        }
        update
    }

    pub(crate) fn has_weak_notar_fallback(&self, block: Block) -> bool {
        self.slots
            .get(&block.slot)
            .and_then(|slot| slot.blocks.get(&block))
            .is_some_and(|tally| tally.fallback.weak)
    }

    pub(crate) fn highest_finalized_slot(&self) -> Option<FinalizedSlot> {
        self.highest_finalized
            .map(|(block, kind)| Self::finalized_slot(block, kind))
    }

    pub(crate) fn prune(&mut self, root: Slot) {
        self.slots = self.slots.split_off(&root);
    }

    fn finalized_slot(block: Block, kind: FinalizationType) -> FinalizedSlot {
        match kind {
            FinalizationType::Slow => FinalizedSlot::Slow(block.slot),
            FinalizationType::Fast => FinalizedSlot::Fast(block.slot),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_and_strong_certificates_use_distinct_thresholds() {
        let block = Block::new_unique(1);
        let mut pool = AxPool::default();
        let notar = AxMessage::Notar(block);
        let approval = AxMessage::NotarApproval(block);

        assert_eq!(pool.add(notar, 0, 0, 59, 100).approval, None);
        let weak = pool.add(notar, 1, 0, 1, 100);
        assert_eq!(weak.approval, Some(approval));
        assert_eq!(weak.strong_parent, None);
        assert!(pool.has_weak_notar_fallback(block));

        assert_eq!(pool.add(approval, 0, 0, 59, 100).strong_parent, None);
        assert_eq!(
            pool.add(AxMessage::NotarFallbackApproval(block), 0, 0, 59, 100)
                .strong_parent,
            None,
        );
        let strong = pool.add(approval, 1, 0, 1, 100);
        assert_eq!(strong.strong_parent, Some(block));
        assert_eq!(strong.approval, None);
    }

    #[test]
    fn approval_relay_and_finalization_do_not_require_a_strong_parent() {
        let block = Block::new_unique(1);
        let mut pool = AxPool::default();
        let notar = AxMessage::Notar(block);
        let approval = AxMessage::NotarApproval(block);

        let weak = pool.add(approval, 0, 0, 20, 100);
        assert_eq!(weak.approval, Some(approval));
        assert_eq!(weak.strong_parent, None);
        assert_eq!(pool.add(approval, 0, 0, 20, 100).approval, None);

        let slow = pool.add(AxMessage::Finalize(block.slot), 1, 0, 80, 100);
        assert!(matches!(slow.finalized, Some((b, FinalizationType::Slow)) if b == block));
        let fast = pool.add(notar, 1, 0, 80, 100);
        assert!(matches!(fast.finalized, Some((b, FinalizationType::Fast)) if b == block));
        assert_eq!(
            pool.highest_finalized_slot(),
            Some(FinalizedSlot::Fast(block.slot))
        );
        assert_eq!(fast.strong_parent, None);
    }

    #[test]
    fn first_primary_vote_and_fallback_ordinal_limit_conflicting_stake() {
        let block = Block::new_unique(1);
        let conflicting_block = Block::new_unique(1);
        let mut pool = AxPool::default();

        pool.add(AxMessage::Notar(block), 0, 0, 60, 100);
        assert_eq!(
            pool.add(AxMessage::Skip(block.slot), 0, 0, 60, 100)
                .primary_vote_stake,
            None,
        );
        pool.add(AxMessage::NotarFallback(block), 0, 0, 60, 100);
        assert_eq!(
            pool.add(AxMessage::NotarFallback(conflicting_block), 0, 0, 60, 100)
                .approval,
            None,
        );

        let fallback_skip = AxMessage::SkipFallback(block.slot);
        let skip_approval = AxMessage::SkipApproval(block.slot);
        let weak = pool.add(fallback_skip, 0, 0, 60, 100);
        assert_eq!(weak.approval, Some(skip_approval));
        assert_eq!(weak.strong_skip, None);
        let strong = pool.add(skip_approval, 0, 0, 60, 100);
        assert_eq!(strong.strong_skip, Some(block.slot));
    }
}
