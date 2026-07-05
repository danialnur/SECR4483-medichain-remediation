<?php
/**
 * auth.php - Staff Key Authentication System (REMEDIATED)
 * ---------------------------------------------------------------
 * Fixes applied:
 *   [FIX-D] Byte-vs-character bound confusion -> mb_strlen() semantic check
 *   [FIX-E] Obsolete cryptographic primitive (MD5) -> PASSWORD_ARGON2ID
 *
 * Secure Coding Principles restored:
 *   - Input Validation Boundaries (measured in the same unit the
 *     interpreter will actually use downstream: characters, not bytes)
 *   - Cryptographic Primitive Agility (password_* API abstracts the
 *     underlying algorithm so it can be upgraded without touching
 *     verification call-sites)
 *
 * This file is intentionally a thin HTTP entrypoint. The hashing and
 * validation logic lives in AuthService.php so it can be unit-tested
 * (see tests/AuthHashTest.php) without requiring a live database
 * connection - db_config.php is only pulled in below, inside the
 * request-handling branch, not at file-load time.
 */

declare(strict_types=1);

require_once __DIR__ . '/AuthService.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {

    require_once __DIR__ . '/db_config.php'; // Expected to expose a PDO instance as $pdo

    $inputKey = isset($_POST['auth_key']) ? (string) $_POST['auth_key'] : '';

    // ------------------------------------------------------------
    // FIX-D: Semantic (character) length boundary, not raw byte length
    //
    // strlen() counts BYTES. In UTF-8, a single visible character can
    // occupy 1-4 bytes. An attacker can therefore submit a string
    // that LOOKS short (few "characters") but is actually composed of
    // many multi-byte code points, or the inverse: a string that is
    // well within a byte budget but explodes downstream when the
    // interpreter re-processes it as characters (e.g. during hashing
    // or regex operations), causing CPU/memory amplification.
    //
    // mb_strlen() decodes the byte stream according to the declared
    // encoding and counts CODE POINTS, matching what any downstream
    // character-oriented function actually operates on. This closes
    // the boundary mismatch that let crafted multi-byte payloads slip
    // past the raw byte check. See AuthService::validate_key_length().
    // ------------------------------------------------------------
    if (!validate_key_length($inputKey)) {
        http_response_code(400);
        die("Fatal Error: Bound overflow detected.");
    }

    // ------------------------------------------------------------
    // FIX-E: Cryptographic Primitive Agility - MD5 -> Argon2id
    //
    // MD5 is a fast, unsalted, non-memory-hard digest. It was designed
    // for integrity checksums, not credential storage. Commodity GPUs
    // compute billions of MD5 hashes per second, and because no salt
    // is applied, identical inputs always produce identical hashes -
    // enabling precomputed rainbow-table reversal (exactly how the
    // breach's "randomly generated credential" hashes were reversed).
    //
    // Argon2id (winner of the Password Hashing Competition) is a
    // memory-hard KDF: verifying a single guess requires allocating a
    // configurable block of RAM (memory cost) for a configurable
    // number of passes (time cost), and is deliberately hard to
    // parallelize on ASICs/GPUs because memory bandwidth, not compute,
    // becomes the bottleneck. Its output additionally embeds a random
    // salt and the cost parameters, so identical inputs never produce
    // identical stored hashes, and cost parameters can be increased
    // over time without changing the verification call-site.
    // ------------------------------------------------------------
    $stmt = $pdo->prepare(
        'SELECT auth_key_hash FROM staff_credentials WHERE username = :u LIMIT 1'
    );
    $stmt->bindValue(':u', $_POST['username'] ?? '', PDO::PARAM_STR);
    $stmt->execute();
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    // Always run password_verify(), even on a lookup miss, using a
    // constant dummy hash, so response timing does not leak whether
    // the username exists (basic user-enumeration hardening).
    $storedHash = $row['auth_key_hash'] ?? DUMMY_HASH_FOR_TIMING_SAFETY;

    if (password_verify($inputKey, $storedHash)) {
        echo "Access Granted.";
    } else {
        http_response_code(401);
        echo "Access Denied.";
    }
}
