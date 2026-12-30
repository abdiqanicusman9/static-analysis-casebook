<?php
// Mistakes go to the server's log, never to the visitor
ini_set('display_errors', '0');
ini_set('log_errors', '1');
set_exception_handler(function (Throwable $err) {
    error_log((string) $err);
    http_response_code(500);
    exit('Something went wrong.');
});

session_start(['cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'use_strict_mode' => true,
               'cookie_secure' => !empty($_SERVER['HTTPS'])]);
$_SESSION['csrf_token'] ??= bin2hex(random_bytes(32));

function require_token(): void {
    $sent = $_POST['csrf_token'] ?? '';
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_string($sent) || !hash_equals($_SESSION['csrf_token'], $sent)) {
        http_response_code(403);
        exit('This form has expired. Load the page again.');
    }
}

function field(string $name): string {
    $value = $_POST[$name] ?? '';
    if (!is_string($value)) { http_response_code(400); exit('Bad request.'); }
    return $value;
}

function id_field(): int {
    $id = filter_var(field('id'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($id === false) { http_response_code(400); exit('Bad request.'); }
    return $id;
}
