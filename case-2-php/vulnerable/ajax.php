<?php
session_start();
include 'admin_class.php';
$crud = new Action();
$action = $_GET['action'] ?? '';
if ($action == 'login') { echo $crud->login(); exit; }
if (!isset($_SESSION['login_id'])) { http_response_code(401); exit('Sign in first.'); }
if ($action == 'save_user') echo $crud->save_user();
if ($action == 'delete_user') echo $crud->delete_user();
