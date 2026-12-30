use laravel::db::{Driver, Transaction};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("docusign_envelope_attempts", |table| {
            table.id();
            table.string("request_ref");
            table.integer("attempt_number").default(1);
            table.string("external_correlation_ref").unique();
            table.string("transaction_id").unique();
            table.string("envelope_id").nullable().unique();
            table.string("account_id").nullable();
            table.big_integer("superseded_by_attempt_id").nullable();
            table.string("state").length(64).default("pending_dispatch");
            table.string("terminal_reason_code").length(64).nullable();
            table.string("handoff_state").length(64).nullable();
            table.string("external_document_ref").nullable();
            table.integer("handoff_attempt_count").default(0);
            table.boolean("is_active").default(true);
            table.timestamp("last_vendor_event_at").nullable();
            table.timestamps();

            table.index(["request_ref", "attempt_number"]);
            table.index(["state", "is_active"]);
        })
        .await?;

    // Enforce at most one active/in-flight attempt per `request_ref` on Postgres & SQLite.
    // (`dispatch_unknown` stays `is_active = true` so no duplicate envelope races a timeout.)
    match tx.driver() {
        Driver::Postgres => {
            tx.query(
                "CREATE UNIQUE INDEX docusign_one_active_attempt_per_request \
                 ON docusign_envelope_attempts (request_ref) WHERE is_active = true",
            )
            .statement()
            .await?;
        }
        Driver::Sqlite => {
            tx.query(
                "CREATE UNIQUE INDEX docusign_one_active_attempt_per_request \
                 ON docusign_envelope_attempts (request_ref) WHERE is_active = 1",
            )
            .statement()
            .await?;
        }
        Driver::MySql | Driver::MariaDb => {
            // MySQL and MariaDB lack partial indexes; a stored generated column returning
            // NULL for inactive rows gives identical DB-level single-active-attempt safety.
            tx.query(
                "ALTER TABLE docusign_envelope_attempts \
                 ADD COLUMN active_request_ref VARCHAR(255) \
                 GENERATED ALWAYS AS (CASE WHEN is_active = 1 THEN request_ref ELSE NULL END) STORED, \
                 ADD UNIQUE INDEX docusign_one_active_attempt_per_request (active_request_ref)",
            )
            .statement()
            .await?;
        }
    }

    Ok(())
}
