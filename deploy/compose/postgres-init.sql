-- Runs once, when the PostgreSQL data volume is created (evaluation stack).
-- The control plane uses the database named in POSTGRES_DB; the orders
-- broker has its own, because a broker's records are not the control
-- plane's. Both are migrated by their service at start (store.migrate).
CREATE DATABASE stit_orders;
