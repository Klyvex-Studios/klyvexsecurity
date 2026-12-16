<?php

use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:5,1');
Route::middleware('throttle:3,1')->group(function () {
    Route::post('/password/reset', [PasswordController::class, 'reset']);
});
