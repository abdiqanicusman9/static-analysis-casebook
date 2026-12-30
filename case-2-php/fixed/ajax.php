<?php
require 'common.php';
require 'admin_class.php';
require_token();
$crud = new Action();
$action = $_GET['action'] ?? '';

if ($action === 'login') {
    if ($crud->login(field('email'), field('password'))) exit('1');
    exit('Invalid email or password.');
}
if (($_SESSION['login_role'] ?? '') !== 'admin') { http_response_code(403); exit('Not allowed.'); }
if ($action === 'save_user') exit($crud->save_user(id_field(), field('fullname'), field('email'), field('contact')) ? '1' : '0');
if ($action === 'delete_user') exit($crud->delete_user(id_field()) ? '1' : '0');
http_response_code(404);
