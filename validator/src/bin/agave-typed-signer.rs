use {
    agave_votor_messages::ax::{AxEpoch, AxSigner},
    base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD},
    clap::{App, Arg, ArgMatches, SubCommand},
    ml_dsa::{Keypair as _, MlDsa44, SigningKey},
    slh_dsa::{
        Sha2_128s, SigningKey as SlhSigningKey,
        signature::{RandomizedSigner, rand_core::UnwrapErr},
    },
    solana_commitment_config::CommitmentConfig,
    solana_entry::block_commitment::{
        BLOCK_COMMITMENT_CONFIG, BlockCommitmentKeypair, COMMITMENT_REGISTRY_OWNER,
        ax_epoch_key_address, commitment_config_address, commitment_key_address,
    },
    solana_keypair::read_keypair_file,
    solana_message::{Message, VersionedMessage, v1, v2},
    solana_perf::typed_signer::{find_ml_dsa_44_address, find_slh_dsa_sha2_128s_address},
    solana_pubkey::Pubkey,
    solana_rent::Rent,
    solana_rpc_client::rpc_client::RpcClient,
    solana_sha256_hasher::hashv,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_system_interface::instruction::transfer,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        collections::BTreeMap,
        error::Error,
        fs::{self, DirBuilder, OpenOptions},
        io::{self, Write},
        path::Path,
        thread::sleep,
        time::{Duration, Instant},
    },
};

fn signing_key(path: &Path) -> Result<SigningKey<MlDsa44>, Box<dyn Error>> {
    let seed = fs::read(path)?;
    if seed.len() != 32 {
        return Err("ML-DSA seed file must contain 32 bytes".into());
    }
    let xi = hashv(&[b"solana-ml-dsa-44-key-derive-v1", &seed]);
    Ok(SigningKey::from_seed(&xi.to_bytes().into()))
}

fn slh_signing_key(path: &Path) -> Result<SlhSigningKey<Sha2_128s>, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    SlhSigningKey::try_from(bytes.as_slice())
        .map_err(|_| "SLH-DSA-SHA2-128s key file must contain 64 bytes".into())
}

fn write_keyfile(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct PrimordialAccount {
    owner: String,
    balance: u64,
    executable: bool,
    data: String,
}

fn quantumglow_genesis(args: &ArgMatches<'_>) -> Result<(), Box<dyn Error>> {
    let leader = read_keypair_file(args.value_of("LEADER_KEYPAIR").unwrap())?.pubkey();
    let vote = read_keypair_file(args.value_of("VOTE_KEYPAIR").unwrap())?.pubkey();
    let block_key = BlockCommitmentKeypair::read(Path::new(args.value_of("KEYFILE").unwrap()))?;
    let key_directory = Path::new(args.value_of("KEY_DIRECTORY").unwrap());
    let accounts_path = Path::new(args.value_of("ACCOUNTS_YAML").unwrap());
    let epoch = args.value_of("epoch").unwrap().parse::<u64>()?;
    let first_slot = args.value_of("first-slot").unwrap().parse()?;
    let slots = args.value_of("slots").unwrap().parse()?;
    let ax_epoch = AxEpoch::new(first_slot, slots)?;
    if accounts_path.try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", accounts_path.display()),
        )
        .into());
    }

    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|error| io::Error::other(error.to_string()))?;
    let mut directory = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(key_directory)?;

    let key_prefix = format!("{vote}.{epoch}");
    let result = (|| {
        let journal = key_directory.join(format!("{key_prefix}.ax-journal"));
        let signer = AxSigner::initialize(ax_epoch, seed, journal)?;
        let keys = signer.public_keys();
        write_keyfile(&key_directory.join(format!("{key_prefix}.ax-seed")), &seed)?;
        write_keyfile(
            &key_directory.join(format!("{key_prefix}.ax-public")),
            &keys.to_bytes(),
        )?;

        let rent = Rent::default();
        let accounts: BTreeMap<_, _> = [
            (commitment_config_address(), BLOCK_COMMITMENT_CONFIG),
            (commitment_key_address(&leader), &block_key.verifying_key()),
            (ax_epoch_key_address(&vote, epoch), &keys.root()),
        ]
        .into_iter()
        .map(|(address, data)| {
            (
                address.to_string(),
                PrimordialAccount {
                    owner: COMMITMENT_REGISTRY_OWNER.to_string(),
                    balance: rent.minimum_balance(data.len()),
                    executable: false,
                    data: BASE64_STANDARD.encode(data),
                },
            )
        })
        .collect();
        let yaml = serde_yaml::to_string(&accounts)?;
        write_keyfile(accounts_path, yaml.as_bytes())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(key_directory);
    }
    result
}

fn rpc_client(args: &ArgMatches<'_>) -> RpcClient {
    RpcClient::new_with_commitment(args.value_of("url").unwrap(), CommitmentConfig::confirmed())
}

fn wait_for_confirmation(rpc: &RpcClient, id: Signature) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let response = rpc.get_signature_statuses(&[id])?;
        if let Some(status) = response.value.into_iter().next().flatten()
            && status.satisfies_commitment(rpc.commitment())
        {
            status.status?;
            println!("confirmed {id} slot={}", status.slot);
            return Ok(());
        }
        sleep(Duration::from_millis(200));
    }
    Err(format!("confirmation timed out for {id}").into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let key_arg = Arg::from_usage("<KEYFILE> 'Signer key file'");
    let scheme_arg = Arg::from_usage("--scheme <SCHEME> 'Transaction signature scheme'")
        .default_value("ml-dsa-44");
    let pq_scheme_arg = scheme_arg
        .clone()
        .possible_values(&["ml-dsa-44", "slh-dsa"]);
    let url_arg = Arg::from_usage("--url <URL> 'Private cluster RPC URL'")
        .default_value("http://127.0.0.1:8899");
    let args = App::new("agave-typed-signer")
        .about("Sign and confirm a transfer on a private Agave cluster")
        .setting(clap::AppSettings::SubcommandRequiredElseHelp)
        .subcommand(
            SubCommand::with_name("keygen")
                .arg(key_arg.clone())
                .arg(pq_scheme_arg.clone()),
        )
        .subcommand(
            SubCommand::with_name("address")
                .arg(key_arg.clone())
                .arg(pq_scheme_arg),
        )
        .subcommand(
            SubCommand::with_name("quantumglow-genesis")
                .about("Generate Quantumglow genesis accounts and local Ax keys")
                .arg(Arg::from_usage(
                    "<LEADER_KEYPAIR> 'Validator identity keypair'",
                ))
                .arg(Arg::from_usage(
                    "<VOTE_KEYPAIR> 'Validator vote account keypair'",
                ))
                .arg(key_arg.clone().help("Block SLH-DSA-SHA2-128s keypair"))
                .arg(Arg::from_usage(
                    "<KEY_DIRECTORY> 'New directory for local Ax files'",
                ))
                .arg(Arg::from_usage(
                    "<ACCOUNTS_YAML> 'New primordial accounts YAML file'",
                ))
                .arg(
                    Arg::from_usage("--first-slot <SLOT> 'First slot of the Ax epoch'")
                        .required(true),
                )
                .arg(
                    Arg::from_usage("--slots <COUNT> 'Number of slots in the Ax epoch'")
                        .required(true),
                )
                .arg(Arg::from_usage("--epoch <EPOCH> 'Genesis epoch number'").default_value("0")),
        )
        .subcommand(
            SubCommand::with_name("confirm")
                .about("Poll RPC for a submitted transaction")
                .arg(Arg::from_usage(
                    "<ID> 'Transaction ID returned by transfer'",
                ))
                .arg(url_arg.clone()),
        )
        .subcommand(
            SubCommand::with_name("transfer")
                .arg(key_arg)
                .arg(Arg::from_usage("<RECIPIENT> 'Recipient address'"))
                .arg(Arg::from_usage("<LAMPORTS> 'Lamports to send'"))
                .arg(scheme_arg.possible_values(&["ml-dsa-44", "slh-dsa", "ed25519", "legacy"]))
                .arg(Arg::from_usage(
                    "--submit-only 'Return after RPC accepts the submission'",
                ))
                .arg(url_arg),
        )
        .get_matches();
    let (command, args) = args.subcommand();
    let args = args.unwrap();
    if command == "confirm" {
        let id = args.value_of("ID").unwrap().parse::<Signature>()?;
        return wait_for_confirmation(&rpc_client(args), id);
    }
    if command == "quantumglow-genesis" {
        return quantumglow_genesis(args);
    }
    let path = Path::new(args.value_of("KEYFILE").unwrap());
    let scheme = args.value_of("scheme").unwrap();
    if command == "keygen" || command == "address" {
        let (address, bump) = if scheme == "slh-dsa" {
            let key = if command == "keygen" {
                let key = SlhSigningKey::<Sha2_128s>::new(&mut UnwrapErr(getrandom::SysRng));
                write_keyfile(path, &key.to_bytes())?;
                key
            } else {
                slh_signing_key(path)?
            };
            find_slh_dsa_sha2_128s_address((&key.as_ref().to_bytes()).into())
        } else {
            if command == "keygen" {
                let seed: [u8; 32] = rand::random();
                write_keyfile(path, &seed)?;
            }
            let key = signing_key(path)?.verifying_key().encode();
            find_ml_dsa_44_address((&key).into())
        };
        println!("{address} bump={bump}");
        return Ok(());
    }

    let recipient = args.value_of("RECIPIENT").unwrap().parse::<Pubkey>()?;
    let lamports = args.value_of("LAMPORTS").unwrap().parse::<u64>()?;
    let rpc = rpc_client(args);
    let blockhash = rpc.get_latest_blockhash()?;
    let config = v1::TransactionConfig {
        compute_unit_limit: Some(1_000),
        loaded_accounts_data_size_limit: Some(64 * 1024),
        ..v1::TransactionConfig::empty()
    };
    let transaction = if scheme == "ml-dsa-44" {
        let signing_key = signing_key(path)?;
        let public_key = signing_key.verifying_key().encode();
        let (payer, bump) = find_ml_dsa_44_address((&public_key).into());
        let message = v1::Message::try_compile_with_config(
            &payer,
            &[transfer(&payer, &recipient, lamports)],
            blockhash,
            config,
        )?;
        let signed_message = VersionedMessage::V2(v2::Message::new(message.clone())).serialize();
        let signature = signing_key
            .expanded_key()
            .sign_randomized(&signed_message, &[], &mut getrandom::SysRng)?
            .encode();
        VersionedTransaction::try_new_v2(
            message,
            v2::TypedSigner::ml_dsa_44(bump, (&public_key).into(), (&signature).into()),
        )?
    } else if scheme == "slh-dsa" {
        let signing_key = slh_signing_key(path)?;
        let public_key = signing_key.as_ref().to_bytes();
        let (payer, bump) = find_slh_dsa_sha2_128s_address((&public_key).into());
        let message = v1::Message::try_compile_with_config(
            &payer,
            &[transfer(&payer, &recipient, lamports)],
            blockhash,
            config,
        )?;
        let signed_message = VersionedMessage::V2(v2::Message::new(message.clone())).serialize();
        let signature = signing_key
            .try_sign_with_rng(&mut getrandom::SysRng, &signed_message)?
            .to_bytes();
        VersionedTransaction::try_new_v2(
            message,
            v2::TypedSigner::slh_dsa_sha2_128s(bump, (&public_key).into(), (&signature).into()),
        )?
    } else {
        let payer = read_keypair_file(path)?;
        let address = payer.pubkey();
        let instruction = transfer(&address, &recipient, lamports);
        if scheme == "legacy" {
            Transaction::new(
                &[&payer],
                Message::new(&[instruction], Some(&address)),
                blockhash,
            )
            .into()
        } else {
            let message =
                v1::Message::try_compile_with_config(&address, &[instruction], blockhash, config)?;
            let signed_message =
                VersionedMessage::V2(v2::Message::new(message.clone())).serialize();
            let signature = payer.sign_message(&signed_message);
            VersionedTransaction::try_new_v2(message, v2::TypedSigner::ed25519(signature.into()))?
        }
    };

    let wire_len = wincode::serialized_size(&transaction)?;
    let id = rpc.send_transaction(&transaction)?;
    println!("submitted {id} wire_len={wire_len}");
    if args.is_present("submit-only") {
        return Ok(());
    }
    wait_for_confirmation(&rpc, id)
}
