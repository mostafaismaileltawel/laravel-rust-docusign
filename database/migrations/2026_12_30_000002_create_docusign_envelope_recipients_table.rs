use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("docusign_envelope_recipients", |table| {
            table.id();
            table
                .foreign_id("envelope_attempt_id")
                .references("docusign_envelope_attempts")
                .cascade_on_delete();
            table.string("recipient_id").length(64);
            table.string("recipient_role").length(64);
            table.string("signing_mode").length(32).default("embedded");
            table.integer("routing_order").default(1);
            table.string("client_user_id").nullable().unique();
            table.string("status").length(64).default("created");
            table.timestamp("signed_at").nullable();
            table.timestamp("declined_at").nullable();
            table.timestamps();

            // Explicit names stay under MySQL/MariaDB's 64-character identifier limit.
            table
                .unique(["envelope_attempt_id", "recipient_id"])
                .name("ds_recipients_attempt_recipient_unique");
            table
                .index(["envelope_attempt_id", "routing_order"])
                .name("ds_recipients_attempt_routing_index");
        })
        .await
}
