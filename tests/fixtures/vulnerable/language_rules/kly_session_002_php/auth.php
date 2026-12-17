<?php

function handleLogin(array $user): void
{
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['authenticated'] = true;
}

function handleLogout(): void
{
    unset($_SESSION['user_id']);
}
