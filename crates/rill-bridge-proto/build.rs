fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_plugin = "../../proto/rill/bridge/v1/bridge.proto";
    let proto_host = "../../proto/rill/bridge/host/v1/host.proto";
    let proto_root = "../../proto";

    println!("cargo:rerun-if-changed={proto_plugin}");
    println!("cargo:rerun-if-changed={proto_host}");

    tonic_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&[proto_plugin, proto_host], &[proto_root])?;

    Ok(())
}
