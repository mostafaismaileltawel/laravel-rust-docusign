use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("docusign_attempt_events", |table| {
            table.id();
            table
                .foreign_id("envelope_attempt_id")
                .references("docusign_envelope_attempts")
                .cascade_on_delete();
            table.string("request_id").nullable();
            table.string("from_state").length(64).nullable();
            table.string("to_state").length(64);
            table.string("source").length(32);
            table.string("reason_code").length(64).nullable();
            table.timestamp("occurred_at");
            table.timestamps();

            table.index(["envelope_attempt_id", "occurred_at"]);
        })
        .await
}
