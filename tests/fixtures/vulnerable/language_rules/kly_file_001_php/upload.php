<?php

function saveAvatar(): void
{
    $dest = 'public/uploads/' . $_FILES['avatar']['name'];
    move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);
}
