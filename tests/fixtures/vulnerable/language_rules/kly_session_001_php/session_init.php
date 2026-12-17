<?php

ini_set('session.cookie_secure', '0');
ini_set('session.cookie_httponly', '0');
session_set_cookie_params([
    'lifetime' => 3600,
    'path' => '/',
    'secure' => false,
    'httponly' => false,
    'samesite' => 'Lax',
]);
session_start();
