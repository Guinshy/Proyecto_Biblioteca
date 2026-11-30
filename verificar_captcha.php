<?php
// Exige tipos de datos exactos en este archivo.
declare(strict_types=1);
// Carga las funciones de sesión, seguridad, captcha y bitácora.
require __DIR__ . '/seguridad.php';

// Indica que la respuesta se enviará en formato JSON con codificación UTF-8.
header('Content-Type: application/json; charset=utf-8');

// Envía una respuesta JSON con el código HTTP indicado y detiene la ejecución.
function responder(int $codigo, array $datos): never
{
    http_response_code($codigo);
    echo json_encode($datos);
    exit;
}

// Solo acepta peticiones enviadas mediante POST.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    responder(405, ['ok' => false, 'mensaje' => 'Método no permitido.']);
}
// Verifica que el token de seguridad del formulario sea válido.
if (!csrf_valido()) {
    responder(400, ['ok' => false, 'mensaje' => 'Solicitud inválida. Recarga la página.']);
}

// Identifica si el captcha se resolvió desde el registro o desde el inicio de sesión.
$contexto = ($_POST['contexto'] ?? '') === 'registro' ? 'registro' : 'login';

// captcha_valido() consume el código: cada intento exige una imagen nueva.
if (captcha_valido((string)($_POST['captcha'] ?? ''))) {
    // Guarda la hora de aprobación para permitir el envío del formulario por un tiempo limitado.
    $_SESSION['captcha_aprobado'] = time();
    responder(200, ['ok' => true]);
}

// Registra el intento fallido en la bitácora y devuelve un aviso al cliente.
bitacora(null, 'CAPTCHA_FALLIDO', $contexto);
responder(200, ['ok' => false, 'mensaje' => 'Código incorrecto. Inténtalo de nuevo.']);