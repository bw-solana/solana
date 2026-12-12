//! Immutable Ax root registration for Quantumglow clusters.
//!
//! Genesis anchors epoch zero. During epoch E, the vote account's identity
//! pays to create its E+1 PDA. The rotation must also be authorized with the
//! dedicated one-time key committed by the E root. No local key directory,
//! gossip state, or wall clock enters execution or replay.

use {
    super::{Bank, ProgramCacheEntry},
    agave_votor_messages::ax::verify_rotation,
    solana_account::ReadableAccount,
    solana_entry::block_commitment::{
        COMMITMENT_REGISTRY_OWNER, ax_epoch_key_address, ax_epoch_key_seeds,
        commitment_config_address, commitment_enabled, parse_registered_key,
    },
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_program_runtime::{
        declare_process_instruction, solana_sbpf::program::BuiltinFunctionDefinition,
    },
    solana_pubkey::Pubkey,
    solana_sdk_ids::{system_program, vote},
    solana_signer::Signer,
    solana_system_interface::instruction as system_instruction,
    solana_transaction::Transaction,
    solana_vote_interface::state::VoteStateV4,
};

pub(super) fn install_if_enabled(bank: &Bank) {
    if bank
        .get_account(&commitment_config_address())
        .is_some_and(|config| commitment_enabled(config.owner(), config.data()))
    {
        bank.add_builtin(
            COMMITMENT_REGISTRY_OWNER,
            "agave_ax_registry",
            ProgramCacheEntry::new_builtin(Entrypoint::register),
        );
    }
}

/// A single legacy packet carrying the new root and the prior epoch's Ax proof.
pub fn rotation_transaction(
    identity: &Keypair,
    vote: &Pubkey,
    current_epoch: u64,
    next_root: [u8; 32],
    proof: &[u8],
    recent_blockhash: Hash,
) -> Transaction {
    let payer = identity.pubkey();
    let ix = Instruction {
        program_id: COMMITMENT_REGISTRY_OWNER,
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(*vote, false),
            AccountMeta::new_readonly(ax_epoch_key_address(vote, current_epoch), false),
            AccountMeta::new(
                ax_epoch_key_address(vote, current_epoch.saturating_add(1)),
                false,
            ),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data: [next_root.as_slice(), proof].concat(),
    };
    Transaction::new_signed_with_payer(&[ix], Some(&payer), &[identity], recent_blockhash)
}

declare_process_instruction!(Entrypoint, 50_000, |invoke_context| {
    let context = invoke_context
        .transaction_context
        .get_current_instruction_context()?;
    context.check_number_of_instruction_accounts(5)?;
    let (next_root, proof) = context
        .get_instruction_data()
        .split_first_chunk::<32>()
        .ok_or(InstructionError::InvalidInstructionData)?;
    let next_root = *next_root;
    let sysvars = invoke_context.environment_config.sysvar_cache();
    let epoch = sysvars.get_clock()?.epoch;
    let next_epoch = epoch
        .checked_add(1)
        .ok_or(InstructionError::ArithmeticOverflow)?
        .to_le_bytes();
    let payer = *context.get_key_of_instruction_account(0)?;
    if !context.is_instruction_account_signer(0)? {
        return Err(InstructionError::MissingRequiredSignature);
    }
    let vote = *context.get_key_of_instruction_account(1)?;
    {
        let account = context.try_borrow_instruction_account(1)?;
        if !vote::check_id(account.get_owner()) {
            return Err(InstructionError::InvalidAccountOwner);
        }
        if VoteStateV4::deserialize(account.get_data(), &vote)?.node_pubkey != payer {
            return Err(InstructionError::IncorrectAuthority);
        }
    }

    let [prefix, voter, epoch_bytes] = ax_epoch_key_seeds(&vote, &next_epoch);
    let (target, bump) =
        Pubkey::find_program_address(&[prefix, voter, epoch_bytes], &COMMITMENT_REGISTRY_OWNER);
    if *context.get_key_of_instruction_account(2)? != ax_epoch_key_address(&vote, epoch)
        || *context.get_key_of_instruction_account(3)? != target
        || !system_program::check_id(context.get_key_of_instruction_account(4)?)
    {
        return Err(InstructionError::InvalidArgument);
    }
    let top_up = {
        let account = context.try_borrow_instruction_account(3)?;
        if !system_program::check_id(account.get_owner()) || !account.get_data().is_empty() {
            return Err(InstructionError::AccountAlreadyInitialized);
        }
        sysvars
            .get_rent()?
            .minimum_balance(next_root.len())
            .max(1)
            .saturating_sub(account.get_lamports())
    };
    let current_root = {
        let account = context.try_borrow_instruction_account(2)?;
        parse_registered_key(account.get_owner(), account.get_data())
            .ok_or(InstructionError::InvalidAccountData)?
    };
    if !verify_rotation(current_root, next_root, proof) {
        return Err(InstructionError::InvalidInstructionData);
    }

    // An unsolicited transfer to the PDA must not prevent registration. Use
    // the portable transfer/allocate/assign sequence even on clusters without
    // CreateAccountAllowPrefund.
    if top_up > 0 {
        invoke_context
            .native_invoke_signed(system_instruction::transfer(&payer, &target, top_up), &[])?;
    }
    let seeds: &[&[u8]] = &[prefix, voter, epoch_bytes, &[bump]];
    invoke_context.native_invoke_signed(
        system_instruction::allocate(&target, next_root.len() as u64),
        &[seeds],
    )?;
    invoke_context.native_invoke_signed(
        system_instruction::assign(&target, &COMMITMENT_REGISTRY_OWNER),
        &[seeds],
    )?;
    let context = invoke_context
        .transaction_context
        .get_current_instruction_context()?;
    context
        .try_borrow_instruction_account(3)?
        .set_data_from_slice(&next_root)?;
    Ok(())
});

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::genesis_utils::{GenesisConfigInfo, create_genesis_config_with_leader},
        agave_votor_messages::ax::{AxEpoch, AxSigner},
        solana_account::Account,
        solana_entry::block_commitment::BLOCK_COMMITMENT_CONFIG,
        solana_leader_schedule::SlotLeader,
        solana_packet::PACKET_DATA_SIZE,
        solana_transaction_error::TransactionError,
    };

    #[test]
    fn registry_is_opt_in() {
        let config = crate::genesis_utils::create_genesis_config(1_000_000).genesis_config;
        let bank = Bank::new_for_tests(&config);
        assert!(bank.get_account(&COMMITMENT_REGISTRY_OWNER).is_none());
    }

    #[test]
    fn rotation_requires_identity_epoch_and_ax_authorization() {
        let identity = Keypair::new();
        let GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(1_000_000_000, &identity.pubkey(), 1_000_000_000);
        genesis_config.rent = solana_rent::Rent::default();
        genesis_config
            .accounts
            .get_mut(&identity.pubkey())
            .unwrap()
            .lamports = 100_000_000;
        let vote = voting_keypair.pubkey();
        let dir = tempfile::tempdir().unwrap();
        let mut signer = AxSigner::initialize(
            AxEpoch::new(0, 1).unwrap(),
            [41; 32],
            dir.path().join("journal"),
        )
        .unwrap();
        let current_root = signer.public_keys().root();
        let next_slot = genesis_config.epoch_schedule.get_first_slot_in_epoch(1);
        let mut successor = AxSigner::initialize(
            AxEpoch::new(next_slot, 1).unwrap(),
            [42; 32],
            dir.path().join("next-journal"),
        )
        .unwrap();
        let next_root = successor.public_keys().root();
        let proof = signer.sign_rotation(next_root).unwrap();
        let registry = |data: &[u8]| Account {
            owner: COMMITMENT_REGISTRY_OWNER,
            data: data.to_vec(),
            lamports: 10_000_000,
            ..Account::default()
        };
        genesis_config.accounts.insert(
            commitment_config_address(),
            registry(BLOCK_COMMITMENT_CONFIG),
        );
        genesis_config
            .accounts
            .insert(ax_epoch_key_address(&vote, 0), registry(&current_root));
        let target = ax_epoch_key_address(&vote, 1);
        for prefunded in [false, true] {
            if prefunded {
                genesis_config.accounts.insert(
                    target,
                    Account {
                        lamports: 10_000_000,
                        owner: system_program::id(),
                        ..Account::default()
                    },
                );
            }
            let (bank, forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
            let tx = |id: &Keypair, epoch, root| {
                rotation_transaction(id, &vote, epoch, root, &proof, bank.last_blockhash())
            };
            let run = |id, epoch, root| bank.process_transaction(&tx(id, epoch, root));
            let error = |err| Err(TransactionError::InstructionError(0, err));
            assert_eq!(
                run(&mint_keypair, 0, next_root),
                error(InstructionError::IncorrectAuthority)
            );
            assert_eq!(
                run(&identity, 1, next_root),
                error(InstructionError::InvalidArgument)
            );
            assert_eq!(
                run(&identity, 0, [0; 32]),
                error(InstructionError::InvalidInstructionData)
            );

            let valid = tx(&identity, 0, next_root);
            assert!(wincode::serialize(&valid).unwrap().len() <= PACKET_DATA_SIZE);
            bank.process_transaction(&valid).unwrap();
            assert_eq!(
                run(&identity, 0, [1; 32]),
                error(InstructionError::AccountAlreadyInitialized)
            );
            let registered = bank.get_account(&target).unwrap();
            assert_eq!(
                parse_registered_key(registered.owner(), registered.data()),
                Some(next_root)
            );
            assert_eq!(
                registered.lamports(),
                if prefunded {
                    10_000_000
                } else {
                    bank.get_minimum_balance_for_rent_exemption(32)
                }
            );
            // A new bank at the epoch boundary accepts only the successor's
            // rotation key. Both the previous and the successor PDA persist.
            let child = Bank::new_from_parent_with_bank_forks(
                &forks,
                bank,
                SlotLeader::default(),
                next_slot,
            );
            assert_eq!(child.epoch(), 1);
            let root2 = [43; 32];
            let publish = |proof: &[u8]| {
                child.process_transaction(&rotation_transaction(
                    &identity,
                    &vote,
                    1,
                    root2,
                    proof,
                    child.last_blockhash(),
                ))
            };
            assert_eq!(
                publish(&proof),
                error(InstructionError::InvalidInstructionData)
            );
            publish(&successor.sign_rotation(root2).unwrap()).unwrap();
            for (epoch, root) in [current_root, next_root, root2].into_iter().enumerate() {
                let account = child
                    .get_account(&ax_epoch_key_address(&vote, epoch as u64))
                    .unwrap();
                assert_eq!(
                    parse_registered_key(account.owner(), account.data()),
                    Some(root)
                );
            }
        }
    }
}
