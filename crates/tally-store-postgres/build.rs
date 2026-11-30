// `sqlx::migrate!` embeds the migration files at compile time; rebuild when one is added or
// edited, or a new migration silently never reaches the binary.
fn main() {
    println!("cargo:rerun-if-changed=../../migrations/postgres");
}
