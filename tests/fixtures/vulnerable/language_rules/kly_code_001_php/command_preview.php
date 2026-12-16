<?php

// Synthetic harmless fixture: untrusted input reaching shell_exec.
function previewGreeting(): void
{
    $message = $_GET['msg'] ?? 'hello';
    shell_exec('echo ' . $message);
}
