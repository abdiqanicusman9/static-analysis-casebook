<?php
include 'db_connect.php';
extract($_POST);
$queryInsert = $conn->prepare("INSERT INTO users (fullname, email, password) VALUES (?, ?, ?)");
$queryInsert->bind_param('sss', $fullname, $email, $passwordHash);
if ($password === $confirm_password) {                                                // original

    $passwordHash = password_hash($password, PASSWORD_DEFAULT);
    $queryInsert->execute();
    echo 1;
}
