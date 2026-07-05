<?php
/**
 * db_config.php - Least-privilege PDO connection factory (REMEDIATED)
 * ---------------------------------------------------------------
 * Original incident notes flagged the connection as running under a
 * high-privilege root account. This factory connects as a scoped
 * 'app_reader' role (SELECT-only on patient_records / staff_credentials)
 * and enables PDO exception mode + emulated-prepares OFF so that
 * placeholders are sent to the server as true bind parameters rather
 * than being interpolated client-side by the driver.
 */

declare(strict_types=1);

require_once __DIR__ . '/env_loader.php';

$dsn = sprintf(
    'mysql:host=%s;dbname=%s;charset=%s',
    getenv('DB_HOST') ?: '127.0.0.1',
    getenv('DB_NAME') ?: 'medic_vault_db',
    getenv('DB_CHARSET') ?: 'utf8mb4'
);

try {
    $pdo = new PDO($dsn, getenv('DB_USER') ?: '', getenv('DB_PASS') ?: '', [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // server-side prepared statements
    ]);
} catch (PDOException $e) {
    http_response_code(500);
    exit('Database connection failed.');
}
