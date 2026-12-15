-- Historical user_agent values do not prove which stages were observed.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '10min';

ALTER TABLE ops_error_logs
    ADD COLUMN IF NOT EXISTS client_user_agent TEXT,
    ADD COLUMN IF NOT EXISTS gateway_user_agent TEXT,
    ADD COLUMN IF NOT EXISTS upstream_user_agent TEXT;
