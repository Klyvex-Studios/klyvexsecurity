<?php

// Synthetic harmless fixture: decoding chain feeding dynamic assertion primitive.
function checkSyntheticExpression(): void
{
    $encoded = '1 === 1';
    $decoded = str_rot13($encoded);
    assert($decoded);
}
