//! Rebuild when package migrations under `database/migrations` change.

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
