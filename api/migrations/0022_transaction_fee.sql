-- Migration 0022: add fee_minor column to transactions
ALTER TABLE transactions ADD COLUMN fee_minor INTEGER NOT NULL DEFAULT 0;
