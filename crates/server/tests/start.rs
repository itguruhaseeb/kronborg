//! Starting on a database that another replica is using.

use kronborg::db::Db;

/// Two gateways on one SQLite file is how an upgrade is tried out and how the tests run two
/// replicas. The one that starts must wait for the other's writes, not give up on them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_starts_on_a_sqlite_file_while_another_writes() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}?mode=rwc", dir.path().join("test.db").display());
    let first = Db::connect(&url).await.unwrap();
    let busy = tokio::spawn(async move {
        loop {
            first.bump().await.unwrap();
        }
    });
    for n in 0..200 {
        if let Err(e) = Db::connect(&url).await {
            panic!("start {n} failed: {e:#}");
        }
    }
    busy.abort();
}
