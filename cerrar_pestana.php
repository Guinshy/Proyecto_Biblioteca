<?php
// Exige coincidencia exacta de tipos de datos en las funciones de este archivo.
declare(strict_types=1);

// Carga las funciones de sesión, registro de actividad y seguridad del sistema.
require __DIR__ . '/seguridad.php';

// Solo actúa si la petición llegó por POST y existe una sesión de usuario activa.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_SESSION['id_usuario'])) {
    // Registra en la bitácora que la sesión terminó por cerrar la pestaña.
    bitacora((int)$_SESSION['id_usuario'], 'LOGOUT_PESTANA', 'Cierre de pestaña');
    // Destruye o cierra la sesión actual del usuario.
    cerrar_sesion();
}

// Responde con estado 204 (sin contenido) ya que este aviso no necesita devolver datos visibles.
http_response_code(204);