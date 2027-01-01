fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_v1 = "../../proto/rill/bridge/v1/bridge.proto";
    let proto_root = "../../proto";

    println!("cargo:rerun-if-changed={proto_v1}");

    tonic_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&[proto_v1], &[proto_root])?;

    Ok(())
}
