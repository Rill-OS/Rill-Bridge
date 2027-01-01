fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_file = "../../proto/rill/bridge/v1/bridge.proto";
    let proto_root = "../../proto";

    println!("cargo:rerun-if-changed={proto_file}");

    tonic_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&[proto_file], &[proto_root])?;

    Ok(())
}
