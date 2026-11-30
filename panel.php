<?php
// Exige tipos de datos exactos en este archivo.
declare(strict_types=1);
// Carga las funciones de sesión, seguridad y ayuda.
require __DIR__ . '/seguridad.php';
// Verifica que haya una sesión activa; si no la hay, redirige a iniciar sesión.
requiere_sesion();
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Panel</title>
    <link rel="stylesheet" href="assets/css/estilos.css">
</head>
<body>
<main class="tarjeta">
    <h1>Login cargado</h1>
    <p class="alerta ok">Sesión iniciada correctamente.</p>
    <!-- Muestra el nombre y rol del usuario guardados en la sesión, escapando caracteres especiales. -->
    <p><strong>Usuario:</strong> <?= e($_SESSION['nombre']) ?></p>
    <p><strong>Rol:</strong> <?= e($_SESSION['rol']) ?></p>

    <!-- Envía una petición POST a logout.php con un token CSRF para cerrar sesión de forma segura. -->
    <form method="post" action="logout.php">
        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <button type="submit">Cerrar sesión</button>
    </form>
</main>
<!-- Detecta cuando se cierra o abandona la pestaña para notificar al servidor. -->
<script src="assets/js/cierre_sesion.js"></script>
</body>
</html>