<?php
// Exige tipos de datos exactos en este archivo.
declare(strict_types=1);
// Carga las funciones de seguridad, sesión y registro de actividad.
require __DIR__ . '/seguridad.php';

// Solo cierra la sesión si la petición viene por POST, el token de seguridad es válido y hay un usuario activo.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && csrf_valido() && !empty($_SESSION['id_usuario'])) {
    // Guarda en el registro que el usuario cerró sesión de forma normal.
    bitacora((int)$_SESSION['id_usuario'], 'LOGOUT');
    // Elimina los datos de sesión para desconectar al usuario.
    cerrar_sesion();
}
// Envía al usuario de vuelta a la pantalla de inicio de sesión.
redirigir('login.php');