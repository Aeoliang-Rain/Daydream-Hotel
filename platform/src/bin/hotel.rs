#[tokio::main]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        None => daydream_platform::hotel::start().await,
        Some(cmd) if cmd == "recover-device" && args.next().is_none() => {
            if let Err(f) = daydream_platform::devices::owner_request().await {
                eprintln!("Device recovery failed ({})", f.1);
                std::process::exit(1);
            }
            println!("Device trust reset recorded. Encrypted history was not restored.");
        }
        _ => {
            eprintln!("Unknown hotel command");
            std::process::exit(2)
        }
    }
}
