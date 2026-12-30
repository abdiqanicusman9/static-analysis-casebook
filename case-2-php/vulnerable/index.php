<?php
session_start();
if (!isset($_SESSION['login_id'])) { header('Location: login.php'); exit; }
echo 'Signed in as ' . htmlspecialchars($_SESSION['login_fullname']) . ', ' . htmlspecialchars($_SESSION['login_role']);
