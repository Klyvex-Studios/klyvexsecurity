<?php

$bio = $_GET['bio'] ?? '';
echo htmlspecialchars($bio, ENT_QUOTES, 'UTF-8');
print htmlentities($_POST['headline'] ?? '', ENT_QUOTES, 'UTF-8');
