<?php

function handleLogin(array $user): void
{
    session_regenerate_id(true);
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['authenticated'] = true;
}

function handleLogout(): void
{
    $_SESSION = [];
    session_destroy();
}
