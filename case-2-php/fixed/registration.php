<?php
require 'common.php';
require 'admin_class.php';
require_token();

function isStrongPassword(string $password): bool {
    return strlen($password) >= 8 &&
           preg_match('/[A-Z]/', $password) &&
           preg_match('/[a-z]/', $password) &&
           preg_match('/[0-9]/', $password) &&
           preg_match('/[\W_]/', $password);
}

if (field('password') !== field('confirm_password')) exit('The passwords are different.');
if (!isStrongPassword(field('password'))) exit('Password must have 8+ chars, uppercase, lowercase, number, symbol.');
echo (new Action())->register(field('fullname'), field('email'), field('password')) ? '1' : 'This did not work.';
