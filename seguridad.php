<?php
// Exige coincidencia exacta de tipos de datos en las funciones de este archivo.
declare(strict_types=1);
// Carga la configuración general del sistema (base de datos, tiempos, correo).
$config = require __DIR__ . '/config.php';

// ---------- Sesión segura ----------
// Detecta si la conexión actual usa HTTPS para proteger la cookie de sesión.
$https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
// Evita que se acepten identificadores de sesión inventados o no iniciados por el servidor.
ini_set('session.use_strict_mode', '1');
// Hace que el identificador de sesión viaje solo por cookie y no por la dirección URL.
ini_set('session.use_only_cookies', '1');
// Asigna un nombre propio a la cookie de sesión del sistema.
session_name('BIBSESSID');
// Configura reglas de protección de la cookie: dura hasta cerrar navegador, aplica en todo el sitio,
// exige HTTPS si está activo, no es accesible desde JavaScript y limita envíos cruzados.
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => $https,
    'httponly' => true,
    'samesite' => 'Lax',
]);
// Inicia o reanuda la sesión del usuario.
session_start();

// ---------- Cabeceras de seguridad ----------
// Indican al navegador restricciones para proteger el sitio contra incrustación, scripts y caché.
header("Content-Security-Policy: default-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'");
// Impide que otras páginas muestren este sitio dentro de un marco incrustado.
header('X-Frame-Options: DENY');
// Evita que el navegador adivine un tipo de archivo distinto al declarado por el servidor.
header('X-Content-Type-Options: nosniff');
// Controla qué información de origen se envía al navegar hacia otras páginas.
header('Referrer-Policy: same-origin');
// Pide al navegador que no guarde copias en caché de estas respuestas sensibles.
header('Cache-Control: no-store');

// ---------- Utilidades ----------
// Crea y reutiliza una única conexión a la base de datos durante la petición.
function db(): PDO
{
    // Guarda la conexión en memoria para no abrir una nueva cada vez que se llama a db().
    static $pdo = null;
    if ($pdo === null) {
        global $config;
        $c = $config['db'];
        try {
            // Conecta a MySQL usando los datos de configuración y codificación UTF-8 completa.
            $pdo = new PDO(
                "mysql:host={$c['host']};port={$c['port']};dbname={$c['name']};charset=utf8mb4",
                $c['user'],
                $c['pass'],
                [
                    // Hace que los errores de base de datos lancen excepciones controlables.
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    // Devuelve los resultados como arreglos asociativos fáciles de leer por nombre de columna.
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    // Usa consultas preparadas nativas para mayor seguridad contra inyección SQL.
                    PDO::ATTR_EMULATE_PREPARES   => false,
                ]
            );
        } catch (PDOException $e) {
            // Guarda el fallo real en el registro interno del servidor y muestra un aviso genérico.
            error_log('Error de conexión BD: ' . $e->getMessage());
            http_response_code(500);
            exit('Error interno del servidor.');
        }
    }
    return $pdo;
}

// Convierte caracteres especiales en texto seguro para mostrar en HTML sin ejecutar código.
function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// Envía al usuario a otra página y detiene la ejecución del script actual.
function redirigir(string $url): never
{
    header('Location: ' . $url);
    exit;
}

// Genera o recupera el token secreto que valida que los formularios vienen del sitio.
function csrf_token(): string
{
    // Crea un código aleatorio nuevo solo si la sesión aún no tiene uno asignado.
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

// Comprueba que el token enviado por el formulario coincida con el guardado en sesión.
function csrf_valido(): bool
{
    $enviado = $_POST['csrf'] ?? '';
    // Compara ambos textos de forma segura para confirmar que el envío es legítimo.
    return is_string($enviado)
        && isset($_SESSION['csrf'])
        && hash_equals($_SESSION['csrf'], $enviado);
}

// Convierte la dirección IP del visitante a formato binario para guardarla en la base de datos.
function ip_binaria(): ?string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $bin = @inet_pton($ip);
    // Si la IP no tiene un formato válido, devuelve null en lugar de fallar.
    return $bin === false ? null : $bin;
}

// Registra acciones relevantes (accesos, fallos, bloqueos o cambios) en la tabla de bitácora.
function bitacora(?int $idUsuario, string $evento, ?string $detalle = null): void
{
    try {
        // Prepara la inserción del evento, el usuario (si aplica), un detalle y la IP.
        $st = db()->prepare(
            'INSERT INTO bitacora_eventos (id_usuario, evento, detalle, direccion_ip)
             VALUES (:u, :e, :d, :ip)'
        );
        // Si no hay usuario identificado, guarda NULL; si lo hay, guarda su número entero.
        $st->bindValue(':u', $idUsuario, $idUsuario === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        // Recorta el nombre del evento y el detalle para ajustarlos al tamaño de la columna.
        $st->bindValue(':e', substr($evento, 0, 50));
        $st->bindValue(':d', $detalle === null ? null : substr($detalle, 0, 255));
        // Guarda la IP en formato binario o NULL si no se pudo convertir.
        $st->bindValue(':ip', ip_binaria(), ip_binaria() === null ? PDO::PARAM_NULL : PDO::PARAM_LOB);
        $st->execute();
    } catch (PDOException $e) {
        // Si falla la bitácora, lo anota en el log sin interrumpir el flujo principal.
        error_log('Error en bitácora: ' . $e->getMessage());
    }
}

// Guarda un mensaje temporal para mostrarlo en la siguiente carga y luego lo borra.
function flash(?string $msg = null): ?string
{
    // Si se pasa un mensaje, lo guarda en sesión para leerlo después.
    if ($msg !== null) {
        $_SESSION['flash'] = $msg;
        return null;
    }
    // Si no se pasa mensaje, recupera el que estaba guardado y lo elimina para no repetirlo.
    $m = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);
    return $m;
}

// Obliga a tener sesión activa y cierra la sesión si pasó demasiado tiempo sin actividad.
function requiere_sesion(): void
{
    global $config;
    // Convierte los minutos máximos de inactividad configurados a segundos.
    $limite = $config['sesion_minutos'] * 60;
    // Si no hay usuario con sesión abierta, lo manda a iniciar sesión.
    if (empty($_SESSION['id_usuario'])) {
        redirigir('login.php');
    }
    // Si pasó más tiempo del permitido desde la última acción, cierra la sesión y avisa.
    if (time() - ($_SESSION['ultima_actividad'] ?? 0) > $limite) {
        cerrar_sesion();
        session_start();
        flash('Tu sesión expiró por inactividad.');
        redirigir('login.php');
    }
    // Actualiza la hora de última actividad porque el usuario sigue usando el sistema.
    $_SESSION['ultima_actividad'] = time();
}

// ---------- Captcha (imagen generada con GD, sin servicios externos) ----------
// Crea un código de 5 caracteres y lo guarda en sesión junto con la hora de creación.
function captcha_generar(): string
{
    // Sin caracteres ambiguos (0/O, 1/I/L)
    $alfabeto = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    $codigo = '';
    // Elige al azar 5 letras o números de la lista segura.
    for ($i = 0; $i < 5; $i++) {
        $codigo .= $alfabeto[random_int(0, strlen($alfabeto) - 1)];
    }
    // Guarda el código y el momento en que se creó para controlar su validez.
    $_SESSION['captcha'] = ['codigo' => $codigo, 'hora' => time()];
    return $codigo;
}

// Revisa si el código ingresado coincide y no ha vencido (máximo 5 minutos); luego lo elimina.
function captcha_valido(string $entrada): bool
{
    $dato = $_SESSION['captcha'] ?? null;
    unset($_SESSION['captcha']); // un solo uso: cada intento exige un código nuevo
    // Verifica que exista el código y que no hayan pasado más de 300 segundos (5 minutos).
    if (!is_array($dato) || time() - $dato['hora'] > 300) {
        return false;
    }
    // Compara lo escrito (en mayúsculas y sin espacios extras) con el código generado.
    return hash_equals($dato['codigo'], strtoupper(trim($entrada)));
}

// El captcha se resuelve en una ventana emergente (verificar_captcha.php).
// Si es correcto, la sesión guarda una "aprobación" válida 2 minutos y de un solo uso,
// que login.php y registro.php exigen antes de procesar el formulario.
function captcha_aprobado(): bool
{
    $t = $_SESSION['captcha_aprobado'] ?? null;
    // Borra la aprobación al revisarla para que sirva una sola vez.
    unset($_SESSION['captcha_aprobado']);
    // Confirma que la marca de tiempo exista y no tenga más de 120 segundos (2 minutos).
    return is_int($t) && time() - $t <= 120;
}

// Comprueba que el correo tenga longitud válida, formato general y estructura de dirección.
// Correo con @, dominio y extensión (.com, .mx, .edu.mx, etc.)
function correo_valido(string $correo): bool
{
    // Revisa tamaño máximo, patrón de correo con extensión y validación nativa de PHP.
    return strlen($correo) <= 254
        && (bool)preg_match('/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/', $correo)
        && filter_var($correo, FILTER_VALIDATE_EMAIL) !== false;
}

// Borra los datos de sesión, caduca la cookie en el navegador y destruye la sesión.
function cerrar_sesion(): void
{
    $_SESSION = [];
    // Si la sesión usa cookie, le pone una fecha pasada para que el navegador la borre.
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

// ---------- Códigos de verificación por correo ----------
// Genera un número aleatorio de 6 dígitos como texto.
function generar_codigo_verificacion(): string
{
    return (string)random_int(100000, 999999);
}

// Envía el código por correo usando SMTP si está configurado, o la función mail() como respaldo.
function enviar_codigo_correo(string $destinatario, string $asunto, string $codigo, string $proposito): bool
{
    global $config;
    // Lee los ajustes de correo, remitente, vigencia del código y servidor SMTP.
    $cfgCorreo = $config['correo'] ?? [];
    $remitente = (string)($cfgCorreo['remitente'] ?? 'biblioteca.proyecto4@gmail.com');
    $nombreRem = (string)($cfgCorreo['nombre_remitente'] ?? 'Biblioteca');
    $minutos   = (int)($cfgCorreo['minutos_expiracion'] ?? 10);
    $smtp      = $cfgCorreo['smtp'] ?? [];

    // Arma el texto del correo indicando para qué sirve el código y en cuántos minutos vence.
    $cuerpo = "Hola,\r\n\r\n"
        . "Tu código de verificación para {$proposito} en el Sistema de Gestión Bibliotecaria es:\r\n\r\n"
        . "    {$codigo}\r\n\r\n"
        . "Este código vence en {$minutos} minutos.\r\n"
        . "Si tú no realizaste esta solicitud, ignora este mensaje.\r\n";

    // Codifica el asunto y el nombre del remitente en UTF-8 para evitar errores con acentos.
    $asuntoCodificado = mb_encode_mimeheader($asunto, 'UTF-8');
    $remitenteCodificado = mb_encode_mimeheader($nombreRem, 'UTF-8') . " <{$remitente}>";

    // Ruta principal: conexión directa por socket al servidor SMTP configurado.
    if (!empty($smtp['host'])) {
        $host = (string)$smtp['host'];
        $port = (int)($smtp['port'] ?? 587);
        $user = (string)($smtp['user'] ?? '');
        $pass = (string)($smtp['pass'] ?? '');
        $sec  = strtolower((string)($smtp['security'] ?? 'tls'));

    // Prepara el tipo de conexión de red y exige revisar que el certificado del servidor sea válido.
    $transport = ($sec === 'ssl') ? "ssl://{$host}:{$port}" : "tcp://{$host}:{$port}";        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer'       => true,
                'verify_peer_name'  => true,
                'allow_self_signed' => false,
            ],
        ]);

        // Abre la conexión con el servidor de correo esperando hasta 15 segundos.
        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client($transport, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
        if (!$fp) {
            error_log("SMTP conexión fallida a {$transport}: [{$errno}] {$errstr}");
            return false;
        }

        // Limita a 15 segundos la espera al leer o escribir en la conexión.
        stream_set_timeout($fp, 15);

        // Lee una respuesta completa del servidor SMTP (incluyendo respuestas de varias líneas).
        $leer = static function () use ($fp): string {
            $resp = '';
            while (($linea = fgets($fp, 515)) !== false) {
                $resp .= $linea;
                // Una línea con un espacio en la cuarta posición indica el final de la respuesta.
                if (strlen($linea) >= 4 && $linea[3] === ' ') {
                    break;
                }
            }
            return $resp;
        };

        // Envía un comando SMTP y verifica que el código de respuesta esté entre los esperados.
        $comando = static function (string $cmd, array $codigosEsperados) use ($fp, $leer): bool {
            fwrite($fp, $cmd . "\r\n");
            $resp = $leer();
            $codigoResp = substr($resp, 0, 3);
            if (!in_array($codigoResp, $codigosEsperados, true)) {
                error_log("SMTP error en [{$cmd}]: {$resp}");
                return false;
            }
            return true;
        };

        // Espera el saludo inicial del servidor de correo.
        $saludo = $leer();
        if (substr($saludo, 0, 3) !== '220') {
            error_log("SMTP saludo inválido: {$saludo}");
            fclose($fp);
            return false;
        }

        // Se presenta ante el servidor de correo.
        $ehloHost = 'localhost';
        if (!$comando("EHLO {$ehloHost}", ['250'])) {
            fclose($fp);
            return false;
        }

        // Activa cifrado TLS si está configurado y vuelve a presentarse con EHLO.
        if ($sec === 'tls') {
            if (!$comando('STARTTLS', ['220'])) {
                fclose($fp);
                return false;
            }
            // Cifra el canal de comunicación una vez aceptado STARTTLS.
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                error_log('SMTP error al activar TLS');
                fclose($fp);
                return false;
            }
            if (!$comando("EHLO {$ehloHost}", ['250'])) {
                fclose($fp);
                return false;
            }
        }

        // Autentica el usuario y contraseña en el servidor SMTP si se proporcionaron.
        if ($user !== '' || $pass !== '') {
            if (!$comando('AUTH LOGIN', ['334'])) {
                fclose($fp);
                return false;
            }
            // Envía el usuario codificado en Base64.
            if (!$comando(base64_encode($user), ['334'])) {
                fclose($fp);
                return false;
            }
            // Envía la contraseña o clave de aplicación codificada en Base64.
            if (!$comando(base64_encode($pass), ['235'])) {
                error_log('SMTP autenticación fallida: revisa usuario y contraseña/clave de aplicación');
                fclose($fp);
                return false;
            }
        }

        // Indica remitente, destinatario y pasa al envío del contenido del mensaje.
        if (!$comando("MAIL FROM:<{$remitente}>", ['250']) || !$comando("RCPT TO:<{$destinatario}>", ['250', '251'])) {
            fclose($fp);
            return false;
        }

        // Solicita permiso al servidor para empezar a transmitir el texto del correo.
        if (!$comando('DATA', ['354'])) {
            fclose($fp);
            return false;
        }

        // Duplica puntos al inicio de línea para evitar que el protocolo corte el mensaje antes de tiempo.
        $cuerpoEscapado = preg_replace('/^\./m', '..', $cuerpo) ?? $cuerpo;
        // Construye las cabeceras y el cuerpo completo del mensaje siguiendo el formato SMTP.
        $mensajeSMTP = "Date: " . date('r') . "\r\n"
            . "From: {$remitenteCodificado}\r\n"
            . "To: <{$destinatario}>\r\n"
            . "Subject: {$asuntoCodificado}\r\n"
            . "MIME-Version: 1.0\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "\r\n"
            . $cuerpoEscapado . "\r\n.";

        // Envía el mensaje, lee la confirmación final, cierra la sesión SMTP y libera la conexión.
        fwrite($fp, $mensajeSMTP . "\r\n");
        $respData = $leer();
        $comando('QUIT', ['221', '250']);
        fclose($fp);

        // Comprueba que el servidor haya aceptado el mensaje completo.
        if (substr($respData, 0, 3) !== '250') {
            error_log("SMTP error al finalizar DATA: {$respData}");
            return false;
        }

        return true;
    }

    // Respaldo usando la configuración de correo de PHP si no hay host SMTP definido.
    $headers = [
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        'From: ' . $remitenteCodificado,
        'Reply-To: ' . $remitente,
        'X-Mailer: PHP/' . PHP_VERSION,
    ];

    // Intenta enviar el correo con la función mail() y anota el error si no se pudo entregar.
    $enviado = mail($destinatario, $asuntoCodificado, $cuerpo, implode("\r\n", $headers));
    if (!$enviado) {
        error_log("No se pudo enviar correo de verificación ({$proposito}) a {$destinatario}");
    }
    return $enviado;
}