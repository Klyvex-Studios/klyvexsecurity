<?php

function findUser(PDO $pdo, mysqli $conn): void
{
    $stmt = $pdo->prepare('SELECT id, name FROM users WHERE id = ?');
    $stmt->execute([$_GET['id']]);

    $mstmt = $conn->prepare('SELECT id, name FROM users WHERE email = ?');
    $email = $_POST['email'];
    $mstmt->bind_param('s', $email);
    $mstmt->execute();
}
