<?php
// Exige tipos de datos exactos en este archivo.
declare(strict_types=1);

// Carga las funciones de sesión, seguridad y base de datos.
require __DIR__ . '/seguridad.php';

// Indica que la respuesta se devolverá en formato JSON con codificación UTF-8.
header('Content-Type: application/json; charset=utf-8');

// Solo acepta peticiones enviadas mediante POST.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'ok' => false,
        'existe' => false,
        'mensaje' => 'Método no permitido.'
    ]);
    exit;
}

// Normaliza el correo a minúsculas y quita espacios sobrantes a los lados.
$correo = strtolower(trim((string)($_POST['correo'] ?? '')));

// Responde indicando que falta escribir el correo si quedó vacío.
if ($correo === '') {
    echo json_encode([
        'ok' => true,
        'existe' => false,
        'mensaje' => 'Escribe el correo electrónico con el que creaste tu cuenta.'
    ]);
    exit;
}

// Revisa que el correo tenga un formato válido antes de consultar la base de datos.
if (!correo_valido($correo)) {
    echo json_encode([
        'ok' => true,
        'existe' => false,
        'mensaje' => 'El correo no tiene un formato válido (ej. nombre@correo.com).'
    ]);
    exit;
}

try {
    // Busca el correo en la tabla de usuarios para saber si existe y está activo.
    $pdo = db();
    $st = $pdo->prepare(
        'SELECT id_usuario, activo
         FROM usuarios
         WHERE LOWER(correo) = :c
         LIMIT 1'
    );
    $st->execute([':c' => $correo]);
    $usuario = $st->fetch();

    if (!$usuario) {
        echo json_encode([
            'ok' => true,
            'existe' => false,
            'mensaje' => 'No existe ninguna cuenta creada con este correo en la plataforma.'
        ]);
        exit;
    }

    // Informa si la cuenta existe pero actualmente está desactivada.
    if ((int)$usuario['activo'] !== 1) {
        echo json_encode([
            'ok' => true,
            'existe' => false,
            'mensaje' => 'Existe una cuenta con este correo, pero se encuentra inactiva.'
        ]);
        exit;
    }

    // Confirma que hay una cuenta activa asociada al correo consultado.
    echo json_encode([
        'ok' => true,
        'existe' => true,
        'mensaje' => 'Cuenta verificada: existe una cuenta activa con este correo.'
    ]);
} catch (Throwable $ex) {
    // Registra el detalle del error en el servidor y envía un mensaje general al cliente.
    error_log('Error en verificar_correo_recuperacion.php: ' . $ex->getMessage());
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'existe' => false,
        'mensaje' => 'Error de conexión con la base de datos al verificar el correo.'
    ]);
}