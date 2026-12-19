fn main() {
    // Without this, cargo does not rebuild when a migration file is added.
    println!("cargo:rerun-if-changed=migrations");
}
