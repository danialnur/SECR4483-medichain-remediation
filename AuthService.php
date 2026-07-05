<?php
/**
 * AuthService.php - Pure authentication/hashing logic (REMEDIATED)
 * ---------------------------------------------------------------
 * Extracted from auth.php so this logic can be unit-tested (and reused)
 * without triggering the HTTP entrypoint's side effects — specifically,
 * without requiring a live database connection. auth.php itself is now
 * a thin HTTP entrypoint that requires this file and wires it up to
 * $_POST / $pdo.
 */

declare(strict_types=1);

/**
 * FIX-D: Semantic (character) length boundary, not raw byte length.
 * See auth.php for the full rationale.
 */
function validate_key_length(string $inputKey): bool
{
    $charLength = mb_strlen($inputKey, 'UTF-8');

    return $charLength > 0 && $charLength <= 256;
}

/**
 * FIX-E: Cryptographic Primitive Agility - MD5 -> Argon2id.
 * Used at credential-provisioning time to generate a new Argon2id hash
 * with explicit, tunable cost parameters.
 */
function hash_staff_key(string $plainKey): string
{
    return password_hash($plainKey, PASSWORD_ARGON2ID, [
        'memory_cost' => 1 << 16, // 64 MiB
        'time_cost'   => 4,
        'threads'     => 2,
    ]);
}

/**
 * A valid-format Argon2id hash that does not correspond to any real
 * credential. Used as the comparison target on a username lookup miss
 * so that password_verify() still runs (constant-time-ish behaviour),
 * preventing response-timing from leaking whether a username exists.
 */
const DUMMY_HASH_FOR_TIMING_SAFETY =
    '$argon2id$v=19$m=65536,t=4,p=1$ZHVtbXlzYWx0ZHVtbXk$AAAAAAAAAAAAAAAAAAAAAA';
