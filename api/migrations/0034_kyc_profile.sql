-- Migration 0034: KYC personal information fields
-- Adds dedicated KYC profile columns to the users table so step-1 of the
-- multi-step KYC wizard can store personal details separately from the
-- main profile (name / phone / country).

ALTER TABLE users ADD COLUMN kyc_first_name TEXT;
ALTER TABLE users ADD COLUMN kyc_last_name  TEXT;
ALTER TABLE users ADD COLUMN kyc_dob        TEXT;
ALTER TABLE users ADD COLUMN kyc_address    TEXT;
ALTER TABLE users ADD COLUMN kyc_city       TEXT;
ALTER TABLE users ADD COLUMN kyc_country    TEXT;

INSERT INTO schema_migrations (version, applied_at) VALUES (34, datetime('now'));
