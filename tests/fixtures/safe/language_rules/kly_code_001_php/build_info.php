<?php

// Benign constant build-info command with no untrusted input or obfuscation.
exec('git rev-parse --short HEAD', $output);
