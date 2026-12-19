fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Without this, cargo does not rebuild when a migration file is added.
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=src/proto");
    let files = protox::compile(["mrt3d/auth/v1/auth.proto"], ["src/proto"])?;
    tonic_prost_build::configure().compile_fds(files)?;
    Ok(())
}
