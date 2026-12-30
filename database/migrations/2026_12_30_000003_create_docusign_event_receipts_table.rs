use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("docusign_event_receipts", |table| {
            table.id();
            table.string("dedupe_key_hash").length(64).unique();
            table.string("payload_hash").length(64);
            table.big_integer("envelope_attempt_id").nullable();
            table.string("vendor_envelope_id").nullable();
            table.string("event_kind").length(64);
            table.long_text("encrypted_payload");
            table.timestamp("vendor_generated_at").nullable();
            table.string("state").length(32).default("pending_enqueue");
            table.timestamp("processing_started_at").nullable();
            table.integer("processing_attempt_count").default(0);
            table.string("safe_error_code").length(64).nullable();
            table.timestamp("received_at");
            table.timestamp("processed_at").nullable();
            table.timestamps();

            table.index(["state", "processing_started_at"]);
            table.index(["vendor_envelope_id", "state"]);
            table.index(["envelope_attempt_id"]);
        })
        .await
}
