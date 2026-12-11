use {
    clap::{App, Arg, ArgMatches, SubCommand},
    ml_dsa::{Keypair as _, MlDsa44, SigningKey},
    solana_commitment_config::CommitmentConfig,
    solana_keypair::read_keypair_file,
    solana_message::{Message, VersionedMessage, v1, v2},
    solana_perf::typed_signer::find_ml_dsa_44_address,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_sha256_hasher::hashv,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_system_interface::instruction::transfer,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        error::Error,
        fs::{self, OpenOptions},
        io::Write,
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

fn keygen(path: &Path) -> Result<(), Box<dyn Error>> {
    let seed: [u8; 32] = rand::random();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(&seed)?;
    Ok(())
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
    let key_arg = Arg::from_usage("<KEYFILE> 'ML-DSA seed file or Solana Ed25519 keypair'");
    let url_arg = Arg::from_usage("--url <URL> 'Private cluster RPC URL'")
        .default_value("http://127.0.0.1:8899");
    let args = App::new("agave-typed-signer")
        .about("Sign and confirm a transfer on a private Agave cluster")
        .setting(clap::AppSettings::SubcommandRequiredElseHelp)
        .subcommand(SubCommand::with_name("keygen").arg(key_arg.clone()))
        .subcommand(SubCommand::with_name("address").arg(key_arg.clone()))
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
                .arg(
                    Arg::from_usage("--scheme <SCHEME> 'Transaction format and signature scheme'")
                        .possible_values(&["ml-dsa-44", "ed25519", "legacy"])
                        .default_value("ml-dsa-44"),
                )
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
    let path = Path::new(args.value_of("KEYFILE").unwrap());
    if command == "keygen" {
        keygen(path)?;
    }
    if command == "keygen" || command == "address" {
        let key = signing_key(path)?.verifying_key().encode();
        let (address, bump) = find_ml_dsa_44_address((&key).into());
        println!("{address} bump={bump}");
        return Ok(());
    }

    let recipient = args.value_of("RECIPIENT").unwrap().parse::<Pubkey>()?;
    let lamports = args.value_of("LAMPORTS").unwrap().parse::<u64>()?;
    let rpc = rpc_client(args);
    let blockhash = rpc.get_latest_blockhash()?;
    let scheme = args.value_of("scheme").unwrap();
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
            let message = v1::Message::try_compile_with_config(
                &address,
                &[instruction],
                blockhash,
                config,
            )?;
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
