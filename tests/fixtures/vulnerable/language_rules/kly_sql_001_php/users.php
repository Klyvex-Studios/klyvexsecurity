<?php

function findUser(PDO $pdo, mysqli $conn): void
{
    $id = $_GET['id'];
    $pdo->query("SELECT id, name FROM users WHERE id = " . $id);
    mysqli_query($conn, "SELECT id, name FROM users WHERE email = '" . $_POST['email'] . "'");
}
