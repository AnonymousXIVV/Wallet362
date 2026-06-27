-- 0014_platform_settings.sql
-- Server-side persistence for platform branding & configuration.
-- A single key/value row stores the entire settings object as JSON,
-- making it visible to all admin sessions and all user browsers.

CREATE TABLE IF NOT EXISTS platform_settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Seed with the canonical defaults so the GET endpoint always returns data
-- even before an admin has saved anything.
INSERT OR IGNORE INTO platform_settings (key, value, updated_at)
VALUES (
  'main',
  json_object(
    'platformName',         'Chain-IQ',
    'platformAbbreviation', 'CIQ',
    'cardBrandName',        'Chain-IQ',
    'cardBrandFollowsPlatformName', 0,
    'platformYear',         '2025',
    'platformPhone',        '+1 (555) 123-4567',
    'platformAddress',      '123 Blockchain Street, Crypto City, CC 12345',
    'supportEmail',         'support@chain-iq.com',
    'heroHeader',           'The next-gen' || char(10) || 'crypto wallet.' || char(10) || 'Powered by insights.',
    'heroStatement',        'Real-time market analytics, DeFi tools, and seamless cross-chain swaps in one non-custodial wallet.',
    'baseCurrency',         'USD',
    'registrationEnabled',  1,
    'kycRequiredForWithdrawals', 1,
    'twoFactorAuthEnabled', 1,
    'sessionTimeoutMinutes',30,
    'maxFailedLoginAttempts', 5,
    'primaryColor',         '#F0B90B',
    'secondaryColor',       '#8E8E93',
    'accentColor',          '#F0B90B',
    'buttonColor',          '#F0B90B',
    'backgroundColor',      '#0a0a0f',
    'textColor',            '#F9FAFB'
  ),
  datetime('now')
);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (14, datetime('now'));
