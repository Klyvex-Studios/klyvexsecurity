<?php

function saveAvatar(): void
{
    if ($_FILES['avatar']['size'] > 2 * 1024 * 1024) {
        throw new RuntimeException('File too large');
    }
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $mime = finfo_file($finfo, $_FILES['avatar']['tmp_name']);
    $allowed = ['image/png', 'image/jpeg'];
    if (!in_array($mime, $allowed, true)) {
        throw new RuntimeException('Unsupported type');
    }
    $opaque = bin2hex(random_bytes(16)) . '.png';
    move_uploaded_file($_FILES['avatar']['tmp_name'], '/var/data/private_avatars/' . $opaque);
}
