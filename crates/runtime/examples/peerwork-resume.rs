//! Standalone delivery control for an already running, verified local receiver.
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("peerwork-resume --local ABS_REGISTRY --participant HANDLE --workspace WORKSPACE_ID --scope ALIAS inspect|resume [--decision-id REVIEWED_ID]");
        return;
    }
    let result = peerwork_runtime::participant_connect::live_delivery::run(&args);
    println!("{result}");
    if result["state"] == "FAILED" || result["state"] == "RESUME_UNCONFIRMED" {
        std::process::exit(1);
    }
}
