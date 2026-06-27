<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Server-side deposit address validation — mirrors admin UI addressValidators.js.
 */
final class CryptoAddressValidator
{
    private const BASE58_RE = '/^[1-9A-HJ-NP-Za-km-z]+$/';
    private const HEX40_RE  = '/^0x[a-fA-F0-9]{40}$/';

    /** @return array{ok: bool, reason: ?string} */
    public static function validate(string $ticker, string $address, ?string $network = null): array
    {
        $trimmed = trim($address);
        if ($trimmed === '') {
            return ['ok' => true, 'reason' => null];
        }

        $t = strtoupper(trim($ticker));
        if ($network !== null && trim($network) !== '') {
            return self::validateForNetwork($t, trim($network), $trimmed);
        }

        return self::validateTicker($t, $trimmed);
    }

    /** @return array{ok: bool, reason: ?string} */
    private static function validateForNetwork(string $ticker, string $network, string $address): array
    {
        $netLower = strtolower($network);

        $validators = [
            [
                'keywords' => ['trc-20', 'tron'],
                'test'     => fn(string $a) => self::isTrx($a),
                'hint'     => 'T + 33 alphanumeric chars (Tron/TRC-20)',
            ],
            [
                'keywords' => ['erc-20', 'ethereum (erc', 'bep-20', 'bnb smart', 'polygon', 'avalanche c-chain', 'arbitrum', 'optimism'],
                'test'     => fn(string $a) => self::isEvm($a),
                'hint'     => '0x + 40 hex chars (EVM-compatible)',
            ],
            [
                'keywords' => ['solana', 'spl'],
                'test'     => fn(string $a) => self::isSol($a),
                'hint'     => '32–44 base58 chars (Solana)',
            ],
            [
                'keywords' => ['stellar', 'xlm'],
                'test'     => fn(string $a) => self::isXlm($a),
                'hint'     => 'G + 55 uppercase base32 chars (Stellar)',
            ],
            [
                'keywords' => ['ripple', 'xrp ledger'],
                'test'     => fn(string $a) => self::isXrp($a),
                'hint'     => 'r + 24–34 chars (XRP Ledger)',
            ],
            [
                'keywords' => ['bitcoin cash', 'bch'],
                'test'     => fn(string $a) => self::isBch($a),
                'hint'     => 'CashAddr (bitcoincash:q…) or legacy 1… / 3…',
            ],
            [
                'keywords' => ['bitcoin (btc)', 'bitcoin'],
                'test'     => fn(string $a) => self::isBtc($a),
                'hint'     => 'bc1… (SegWit) or 1… / 3… (Legacy)',
            ],
            [
                'keywords' => ['lightning'],
                'test'     => fn(string $a) => self::isLn($a),
                'hint'     => 'lnbc… Lightning invoice or LNURL',
            ],
            [
                'keywords' => ['litecoin'],
                'test'     => fn(string $a) => self::isLtc($a),
                'hint'     => 'ltc1… (Bech32) or L… / M… (Legacy)',
            ],
            [
                'keywords' => ['dogecoin'],
                'test'     => fn(string $a) => self::isDoge($a),
                'hint'     => 'D + 34 chars (Dogecoin)',
            ],
            [
                'keywords' => ['cardano'],
                'test'     => fn(string $a) => self::isAda($a),
                'hint'     => 'addr1… or DdzFF… (Cardano)',
            ],
            [
                'keywords' => ['polkadot'],
                'test'     => fn(string $a) => strlen($a) >= 46 && strlen($a) <= 48 && preg_match(self::BASE58_RE, $a),
                'hint'     => '~47 base58 chars (Polkadot)',
            ],
            [
                'keywords' => ['near protocol', 'near'],
                'test'     => fn(string $a) => preg_match('/^[a-z0-9_-]{2,64}\.near$/', $a) || preg_match('/^[a-f0-9]{64}$/', $a),
                'hint'     => 'name.near or 64-char hex (NEAR)',
            ],
        ];

        foreach ($validators as $nfv) {
            $matched = false;
            foreach ($nfv['keywords'] as $kw) {
                if (str_contains($netLower, $kw)) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                continue;
            }
            $test = $nfv['test'];
            if ($test($address)) {
                return ['ok' => true, 'reason' => null];
            }
            return ['ok' => false, 'reason' => "Not a valid {$network} address. Expected: {$nfv['hint']}."];
        }

        return self::validateTicker($ticker, $address);
    }

    /** @return array{ok: bool, reason: ?string} */
    private static function validateTicker(string $ticker, string $address): array
    {
        $multi = [
            'USDT' => [
                [fn(string $a) => self::isEvm($a), 'ERC-20 / BEP-20 / Polygon'],
                [fn(string $a) => self::isTrx($a), 'TRC-20 (Tron)'],
                [fn(string $a) => self::isSol($a), 'SPL (Solana)'],
            ],
            'USDC' => [
                [fn(string $a) => self::isEvm($a), 'ERC-20 / BEP-20 / Polygon / Avalanche'],
                [fn(string $a) => self::isSol($a), 'SPL (Solana)'],
            ],
            'BNB' => [
                [fn(string $a) => self::isEvm($a), 'BEP-20 (BSC)'],
                [fn(string $a) => preg_match('/^bnb1[a-z0-9]{38}$/', $a), 'BEP-2'],
            ],
            'LINK' => [[fn(string $a) => self::isEvm($a), 'ERC-20 / BEP-20']],
            'MATIC' => [[fn(string $a) => self::isEvm($a), 'Polygon / ERC-20']],
            'AVAX' => [
                [fn(string $a) => self::isEvm($a), 'C-Chain (EVM)'],
                [fn(string $a) => preg_match('/^X-avax1[a-z0-9]{38,}$/', $a), 'X-Chain'],
            ],
            'FIL' => [
                [fn(string $a) => preg_match('/^f[0-4][a-zA-Z0-9]+$/', $a), 'Filecoin native'],
                [fn(string $a) => self::isEvm($a), 'FEVM (ERC-20)'],
            ],
        ];

        if (isset($multi[$ticker])) {
            foreach ($multi[$ticker] as [$test, $label]) {
                if ($test($address)) {
                    return ['ok' => true, 'reason' => null];
                }
            }
            $names = implode(', ', array_map(fn($f) => $f[1], $multi[$ticker]));
            return ['ok' => false, 'reason' => "Not a recognised {$ticker} address format. Valid formats: {$names}."];
        }

        $rules = [
            'BTC'  => fn(string $a) => preg_match('/^bc1[a-z0-9]{8,87}$/', $a) || preg_match('/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/', $a),
            'ETH'  => fn(string $a) => self::isEvm($a),
            'SOL'  => fn(string $a) => self::isSol($a),
            'TRX'  => fn(string $a) => self::isTrx($a),
            'XLM'  => fn(string $a) => self::isXlm($a),
            'UNI'  => fn(string $a) => self::isEvm($a),
            'SHIB' => fn(string $a) => self::isEvm($a),
            'XRP'  => fn(string $a) => self::isXrp($a),
            'ADA'  => fn(string $a) => self::isAda($a),
            'DOGE' => fn(string $a) => self::isDoge($a),
            'LTC'  => fn(string $a) => self::isLtc($a),
            'BCH'  => fn(string $a) => self::isBch($a),
            'DOT'  => fn(string $a) => strlen($a) >= 46 && strlen($a) <= 48 && preg_match(self::BASE58_RE, $a),
            'NEAR' => fn(string $a) => preg_match('/^[a-z0-9_-]{2,64}\.near$/', $a) || preg_match('/^[a-f0-9]{64}$/', $a),
        ];

        if (isset($rules[$ticker])) {
            if ($rules[$ticker]($address)) {
                return ['ok' => true, 'reason' => null];
            }
            return ['ok' => false, 'reason' => "Not a valid {$ticker} address."];
        }

        if (strlen($address) >= 20) {
            return ['ok' => true, 'reason' => null];
        }
        return ['ok' => false, 'reason' => 'Address looks too short to be valid.'];
    }

    /** @param string[] $addresses */
    public static function assertAllValid(string $ticker, array $addresses, ?string $network = null): void
    {
        foreach ($addresses as $addr) {
            $result = self::validate($ticker, $addr, $network);
            if (!$result['ok']) {
                ciq_error('bad_request', $result['reason'] ?? 'Invalid address format', 400);
            }
        }
    }

    private static function isEvm(string $a): bool { return (bool)preg_match(self::HEX40_RE, $a); }
    private static function isTrx(string $a): bool { return (bool)preg_match('/^T[a-zA-Z0-9]{33}$/', $a); }
    private static function isSol(string $a): bool { return strlen($a) >= 32 && strlen($a) <= 44 && (bool)preg_match(self::BASE58_RE, $a); }
    private static function isXlm(string $a): bool { return (bool)preg_match('/^G[A-Z2-7]{55}$/', $a); }
    private static function isXrp(string $a): bool { return (bool)preg_match('/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/', $a); }
    private static function isBtc(string $a): bool { return (bool)preg_match('/^(bc1[a-z0-9]{8,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/', $a); }
    private static function isLtc(string $a): bool { return (bool)preg_match('/^(ltc1[a-z0-9]{8,87}|[LM3][a-km-zA-HJ-NP-Z1-9]{25,34})$/', $a); }
    private static function isDoge(string $a): bool { return (bool)preg_match('/^D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}$/', $a); }
    private static function isAda(string $a): bool { return (bool)preg_match('/^addr1[a-z0-9]{50,98}$/', $a) || (bool)preg_match('/^DdzFF[a-zA-Z0-9]{50,}$/', $a); }
    private static function isBch(string $a): bool { return (bool)preg_match('/^(bitcoincash:)?[qp][a-z0-9]{41}$/', $a) || (bool)preg_match('/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/', $a); }
    private static function isLn(string $a): bool { return (bool)preg_match('/^ln(bc|tb|bcrt)[0-9a-z]+$/', strtolower($a)); }
}
