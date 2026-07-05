<?php
/**
 * search.php - Patient & Medical Record Search Proxy (REMEDIATED)
 * ---------------------------------------------------------------
 * Fixes applied:
 *   [FIX-A] SQL Injection  -> PDO prepared statement (data/command separation)
 *   [FIX-B/C] Reflected XSS -> context-aware output encoding via htmlspecialchars()
 *
 * Secure Coding Principles restored:
 *   - Separation of Data and Command (data-plane vs command-plane)
 *   - Input Validation Boundaries (type/length checks before use)
 *   - Least Privilege (DB user should be a scoped 'app_reader' role, not root)
 */

declare(strict_types=1);

require_once __DIR__ . '/db_config.php'; // Expected to expose a PDO instance as $pdo

// --------------------------------------------------------------------
// 1. INPUT VALIDATION BOUNDARY
//    Never trust superglobals. Validate presence, type, and length
//    BEFORE the value is allowed to touch any downstream sink.
// --------------------------------------------------------------------
$keyword = isset($_GET['keyword']) ? (string) $_GET['keyword'] : '';

// Reject overly long input outright (defensive boundary, not a security
// control by itself -- the real protection is the prepared statement below).
if (mb_strlen($keyword, 'UTF-8') > 128) {
    http_response_code(400);
    echo "Invalid request: keyword too long.";
    exit;
}

// --------------------------------------------------------------------
// 2. DATA/COMMAND SEPARATION (fixes Hidden Flaw A - SQL Injection)
//
//    The vulnerable version built the SQL command by string concatenation,
//    so attacker-supplied bytes were parsed by the SQL engine as part of
//    the COMMAND PLANE (i.e. they could inject new clauses/operators).
//
//    A prepared statement pre-compiles the SQL command plane on the
//    server *before* any user data is attached. The bound parameter is
//    then transmitted separately and is only ever treated as a literal
//    value by the query planner - it can never be re-interpreted as
//    SQL syntax, regardless of what characters it contains.
// --------------------------------------------------------------------
$sql = "SELECT id, name, illness_history
        FROM patient_records
        WHERE name LIKE :pattern
        LIMIT 50";

$stmt = $pdo->prepare($sql);
$stmt->bindValue(':pattern', '%' . $keyword . '%', PDO::PARAM_STR);
$stmt->execute();

$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

// --------------------------------------------------------------------
// 3. CONTEXT-AWARE OUTPUT ENCODING (fixes Hidden Flaw B/C - Reflected XSS)
//
//    The vulnerable version echoed raw user input straight into an
//    HTML response body. Because the interpreter's output stream has
//    no concept of "trusted" vs "untrusted" text, any bytes forming
//    valid HTML/JS syntax (e.g. "<script>") were rendered as markup
//    by the browser, not displayed as inert text.
//
//    htmlspecialchars() re-encodes the five HTML-significant
//    characters (<, >, &, ", ') into their entity equivalents
//    (&lt; &gt; &amp; &quot; &#039;) so the browser's HTML parser can
//    only ever interpret them as literal characters to display, never
//    as tag/attribute boundaries. This is "general sanitization"
//    done correctly *for the HTML body context specifically* -
///   generic filtering (e.g. blacklisting "<script>") fails because it
//    does not account for every possible HTML/JS execution context
//    (event handlers, attribute breakouts, encoded payloads, etc.).
// --------------------------------------------------------------------
$safeKeyword = htmlspecialchars($keyword, ENT_QUOTES | ENT_HTML5, 'UTF-8');

header('Content-Type: text/html; charset=UTF-8');

if (count($rows) > 0) {
    foreach ($rows as $row) {
        $safeName    = htmlspecialchars($row['name'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $safeHistory = htmlspecialchars($row['illness_history'], ENT_QUOTES | ENT_HTML5, 'UTF-8');

        echo "<div>Result found for keyword: {$safeKeyword}<br>";
        echo "Patient: {$safeName} | History: {$safeHistory}</div><hr>";
    }
} else {
    echo "No records found for: {$safeKeyword}";
}
