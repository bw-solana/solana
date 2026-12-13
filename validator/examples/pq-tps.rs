#![allow(clippy::arithmetic_side_effects)]
//! Generate unique, pre-signed v2 transfers for the local Quantumglow TPS test.
use {
    ml_dsa::{Keypair as _, MlDsa44, SigningKey},
    rayon::prelude::*,
    slh_dsa::{
        Sha2_128s, SigningKey as SlhSigningKey,
        signature::{RandomizedSigner, rand_core::UnwrapErr},
    },
    solana_hash::Hash,
    solana_message::{VersionedMessage, v1, v2},
    solana_perf::typed_signer::{find_ml_dsa_44_address, find_slh_dsa_sha2_128s_address},
    solana_pubkey::Pubkey,
    solana_system_interface::instruction::transfer,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        env,
        fs::{self, File},
        io::{BufWriter, Write},
        time::Instant,
    },
};

enum Key {
    Ml(Box<SigningKey<MlDsa44>>),
    Slh(Box<SlhSigningKey<Sha2_128s>>),
}

impl Key {
    fn from_bytes(bytes: &[u8]) -> Self {
        match bytes.len() {
            32 => Self::Ml(Box::new(SigningKey::from_seed(bytes.try_into().unwrap()))),
            64 => Self::Slh(Box::new(SlhSigningKey::try_from(bytes).unwrap())),
            _ => panic!("invalid key length"),
        }
    }

    fn address(&self) -> (Pubkey, u8) {
        match self {
            Self::Ml(key) => find_ml_dsa_44_address((&key.verifying_key().encode()).into()),
            Self::Slh(key) => {
                find_slh_dsa_sha2_128s_address((&key.as_ref().as_ref().to_bytes()).into())
            }
        }
    }

    fn sign(&self, bump: u8, bytes: &[u8]) -> v2::TypedSigner {
        match self {
            Self::Ml(key) => {
                let signature = key
                    .expanded_key()
                    .sign_randomized(bytes, &[], &mut getrandom::SysRng)
                    .unwrap()
                    .encode();
                v2::TypedSigner::ml_dsa_44(
                    bump,
                    (&key.verifying_key().encode()).into(),
                    (&signature).into(),
                )
            }
            Self::Slh(key) => {
                let signature = key
                    .try_sign_with_rng(&mut getrandom::SysRng, bytes)
                    .unwrap()
                    .to_bytes();
                v2::TypedSigner::slh_dsa_sha2_128s(
                    bump,
                    (&key.as_ref().as_ref().to_bytes()).into(),
                    (&signature).into(),
                )
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let [_, operation, value, count] = args.as_slice() else {
        return Err(
            "usage: pq-tps prepare ml|slh PAIRS  or  pq-tps sign GENESIS_HASH COUNT".into(),
        );
    };
    let count: usize = count.parse()?;
    assert!(count > 0);
    if operation == "prepare" {
        let seeds: Vec<_> = (0..count)
            .into_par_iter()
            .map(|_| match value.as_str() {
                "ml" => rand::random::<[u8; 32]>().to_vec(),
                "slh" => SlhSigningKey::<Sha2_128s>::new(&mut UnwrapErr(getrandom::SysRng))
                    .to_bytes()
                    .to_vec(),
                _ => panic!("expected ml or slh"),
            })
            .collect();
        let mut keys = File::options();
        keys.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            keys.mode(0o600);
        }
        serde_json::to_writer(keys.open("seeds.json")?, &seeds)?;
        let mut yaml = File::create_new("transfers.yaml")?;
        let mut targets = File::create_new("targets.txt")?;
        for seed in seeds {
            let payer = Key::from_bytes(&seed).address().0;
            let recipient = Pubkey::new_unique();
            writeln!(targets, "{recipient}")?;
            for address in [payer, recipient] {
                writeln!(
                    yaml,
                    "'{address}':\n  owner: '11111111111111111111111111111111'\n  balance: 100000000000\n  executable: false\n  data: ''"
                )?;
            }
        }
        return Ok(());
    }
    assert_eq!(operation, "sign");
    let blockhash: Hash = value.parse()?;
    let seeds: Vec<Vec<u8>> = serde_json::from_reader(File::open("seeds.json")?)?;
    let targets = fs::read_to_string("targets.txt")?;
    let pairs: Vec<_> = seeds
        .par_iter()
        .zip_eq(targets.lines().collect::<Vec<_>>().into_par_iter())
        .map(|(seed, addr)| {
            let key = Key::from_bytes(seed);
            let (payer, bump) = key.address();
            (key, payer, bump, addr.parse::<Pubkey>().unwrap())
        })
        .collect();
    let mut wire = BufWriter::new(File::create_new("wire.bin")?);
    let mut ids = BufWriter::new(File::create_new("ids.txt")?);
    let start = Instant::now();
    for first in (0..count).step_by(2048) {
        let end = (first + 2048).min(count);
        let batch: Vec<_> = (first..end)
            .into_par_iter()
            .map(|ordinal| {
                let (key, payer, bump, target) = &pairs[ordinal % pairs.len()];
                // Vary the amount to make messages unique even with a shared recent blockhash.
                let amount = 1 + (ordinal / pairs.len()) as u64;
                let message = v1::Message::try_compile_with_config(
                    payer,
                    &[transfer(payer, target, amount)],
                    blockhash,
                    v1::TransactionConfig {
                        compute_unit_limit: Some(1_000),
                        loaded_accounts_data_size_limit: Some(64 * 1024),
                        ..v1::TransactionConfig::empty()
                    },
                )
                .unwrap();
                let bytes = VersionedMessage::V2(v2::Message::new(message.clone())).serialize();
                let tx =
                    VersionedTransaction::try_new_v2(message, key.sign(*bump, &bytes)).unwrap();
                (wincode::serialize(&tx).unwrap(), tx.signatures[0])
            })
            .collect();
        for (bytes, id) in batch {
            wire.write_all(&(bytes.len() as u32).to_le_bytes())?;
            wire.write_all(&bytes)?;
            writeln!(ids, "{id}")?;
        }
        eprintln!(
            "{end}/{count} {:.1} tx/s",
            end as f64 / start.elapsed().as_secs_f64()
        );
    }
    wire.flush()?;
    ids.flush()?;
    Ok(())
}
