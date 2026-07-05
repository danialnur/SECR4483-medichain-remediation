<?php
/**
 * crypto_vault.php - Patient Medical Records Symmetric Protection (REMEDIATED)
 * ---------------------------------------------------------------
 * Fixes applied:
 *   [FIX-F] AES-128-ECB (unauthenticated, pattern-leaking) -> AES-256-GCM (AEAD)
 *   [FIX-G] Hardcoded key -> externalised secret loaded from .env
 *
 * Wire format produced by CryptoVault::encrypt():
 *   base64( IV[12 bytes] || CIPHERTEXT[variable] || TAG[16 bytes] )
 *
 * Secure Coding Principles restored:
 *   - Cryptographic Primitive Agility (mode is isolated behind a function)
 *   - Confidentiality AND Integrity (GCM authenticates, ECB does not)
 *   - Secret Management (key is never committed to source control)
 */

declare(strict_types=1);

require_once __DIR__ . '/env_loader.php'; // loads KEY=... from .env into getenv()

final class CryptoVaultException extends \RuntimeException {}

final class CryptoVault
{
    private const CIPHER    = 'aes-256-gcm';
    private const IV_BYTES  = 12; // 96-bit nonce recommended for GCM
    private const TAG_BYTES = 16; // 128-bit authentication tag

    private string $key; // raw 32-byte key material

    public function __construct(string $base64Key)
    {
        $key = base64_decode($base64Key, true);
        if ($key === false || strlen($key) !== 32) {
            throw new CryptoVaultException('Vault key must decode to exactly 32 bytes.');
        }
        $this->key = $key;
    }

    /**
     * FIX-F: ECB -> AEAD (AES-256-GCM)
     *
     * ECB encrypts each 16-byte block independently with the same key
     * and no chaining. Identical plaintext blocks (e.g. the repeated
     * "DIAGNOSIS: Stage-2 Carcinoma" strings across patient records)
     * therefore always produce identical ciphertext blocks. An
     * attacker who cannot decrypt anything can still see which
     * records share diagnoses/treatments purely from ciphertext block
     * repetition - a structural confidentiality leak independent of
     * key strength.
     *
     * GCM is CTR-mode encryption (each block is XORed with a unique
     * keystream derived from the IV + a counter, so identical
     * plaintext blocks never produce identical ciphertext blocks)
     * combined with a GHASH-based Message Authentication Code. The
     * MAC is computed over the ciphertext (and any Associated Data)
     * and produces the 16-byte tag. On decryption, PHP recomputes the
     * tag and compares it in constant time; on any mismatch it fails
     * closed. This gives both confidentiality (no pattern leakage)
     * and integrity/authenticity (tampering is detected, not silently
     * decrypted into corrupted plaintext).
     */
    public function encrypt(string $plaintext, string $associatedData = ''): string
    {
        // A fresh, cryptographically random IV MUST be generated for
        // EVERY encryption operation performed under the same key.
        // GCM's confidentiality and integrity guarantees both rely on
        // (key, IV) pairs never repeating: reusing an IV with the same
        // key allows an attacker to XOR two ciphertexts and cancel out
        // the keystream, recovering the XOR of the two plaintexts, and
        // for GCM specifically it also leaks the authentication
        // subkey, allowing forgery of valid tags for arbitrary
        // messages. random_bytes() is a CSPRNG, so IVs are practically
        // guaranteed to be unique across the vault's operational
        // lifetime for a given key.
        $iv  = random_bytes(self::IV_BYTES);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $associatedData,
            self::TAG_BYTES
        );

        if ($ciphertext === false) {
            throw new CryptoVaultException('Encryption failed.');
        }

        // Low-level serialization: pack IV || ciphertext || TAG into one
        // byte string with fixed-width framing (IV and TAG have known,
        // constant lengths), then base64-encode the whole frame for
        // safe transport as JSON/text.
        return base64_encode($iv . $ciphertext . $tag);
    }

    /**
     * Reverses encrypt(): splits the fixed-width IV and TAG off the
     * ends of the frame, leaving the ciphertext in the middle, then
     * asks openssl to decrypt+verify in one call.
     */
    public function decrypt(string $encoded, string $associatedData = ''): string
    {
        $raw = base64_decode($encoded, true);
        if ($raw === false || strlen($raw) < self::IV_BYTES + self::TAG_BYTES) {
            throw new CryptoVaultException('Malformed ciphertext frame.');
        }

        $iv         = substr($raw, 0, self::IV_BYTES);
        $tag        = substr($raw, -self::TAG_BYTES);
        $ciphertext = substr($raw, self::IV_BYTES, -self::TAG_BYTES);

        // THE RUNTIME TRAP, closed: openssl_decrypt() with GCM returns
        // `false` (not an exception) on a tag mismatch. We check the
        // return value explicitly and convert it into a controlled,
        // isolated exception rather than letting a falsy value
        // silently propagate into downstream string operations
        // (which is what caused the "unhandled runtime failure" noted
        // in the original brief).
        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $associatedData
        );

        if ($plaintext === false) {
            // Fail closed: authentication tag did not match, meaning
            // the ciphertext (or associated data) was tampered with,
            // truncated, or encrypted under a different key/IV.
            throw new CryptoVaultException('Authentication failed: ciphertext has been tampered with or is corrupt.');
        }

        return $plaintext;
    }
}

// --------------------------------------------------------------------
// HTTP entrypoint
// --------------------------------------------------------------------
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');

    $medicalPayload = (string) ($_POST['payload'] ?? '');

    // FIX-G: key is no longer a literal in source. It is loaded from
    // the process environment (populated from a .env file that is
    // excluded from version control - see .gitignore / .env.example).
    $base64Key = getenv('VAULT_KEY_BASE64');
    if ($base64Key === false || $base64Key === '') {
        http_response_code(500);
        echo json_encode(['status' => 'error', 'message' => 'Server misconfiguration: vault key not set.']);
        exit;
    }

    try {
        $vault     = new CryptoVault($base64Key);
        $encrypted = $vault->encrypt($medicalPayload);

        echo json_encode(['status' => 'vaulted', 'data' => $encrypted]);
    } catch (CryptoVaultException $e) {
        // Isolated, well-typed failure - not a crash, not a partial
        // write, no plaintext or key material in the error response.
        http_response_code(500);
        echo json_encode(['status' => 'error', 'message' => 'Cryptographic operation failed.']);
    }
}
