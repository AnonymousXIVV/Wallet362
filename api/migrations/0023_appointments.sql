-- Migration 0023: add appointments JSON column to users table
-- Stores an array of CRM appointment objects, max 50, as a JSON blob.
ALTER TABLE users ADD COLUMN appointments TEXT NOT NULL DEFAULT '[]';
