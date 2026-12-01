<?php
// Exige tipos de datos estrictos en este archivo.
declare(strict_types=1);

// Carga las funciones de sesión, seguridad y base de datos.
require __DIR__ . '/seguridad.php';

// Si el usuario ya tiene sesión iniciada, lo envía directo al panel.
if (!empty($_SESSION['id_usuario'])) {
    redirigir('panel.php');
}

// Prepara las variables iniciales para errores, correo escrito y mensajes de aviso.
$error = null;
$correo = '';
// Recupera mensajes guardados entre páginas (por ejemplo, tras cerrar sesión o registrarse).
$mensaje = flash();

// Mensaje genérico para no revelar si el correo existe o si la cuenta está bloqueada.
const MSG_FALLO = 'Credenciales incorrectas o cuenta bloqueada temporalmente.';

// Procesa el envío del formulario de inicio de sesión.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verifica que la petición venga del formulario legítimo de la página.
    if (!csrf_valido()) {
        http_response_code(400);
        $error = 'Solicitud inválida. Recarga la página e inténtalo de nuevo.';
    } elseif (!captcha_aprobado()) {
        // El captcha se revisa antes de tocar la cuenta.
        $correo = strtolower(trim((string)($_POST['correo'] ?? '')));
        // Registra en la bitácora que se intentó entrar sin aprobar el captcha.
        bitacora(null, 'CAPTCHA_OMITIDO', 'login');
        $error = 'Debes resolver el captcha para iniciar sesión.';
    } else {
        // Limpia y normaliza el correo, toma la contraseña y lee los límites configurados.
        $correo = strtolower(trim((string)($_POST['correo'] ?? '')));
        $pass = (string)($_POST['password'] ?? '');
        $maxIntentos = (int)$config['max_intentos'];
        $minBloqueo = (int)$config['minutos_bloqueo'];

        try {
            // Busca el usuario y su rol, y calcula si tiene un bloqueo activo o ya vencido.
            $st = db()->prepare(
                'SELECT u.id_usuario, u.nombre, u.password_hash, u.activo,
                        u.intentos_fallidos, r.nombre_rol,
                        (u.fecha_bloqueo_hasta IS NOT NULL
                         AND u.fecha_bloqueo_hasta > NOW()) AS bloqueado,
                        (u.fecha_bloqueo_hasta IS NOT NULL
                         AND u.fecha_bloqueo_hasta <= NOW()) AS bloqueo_vencido
                 FROM usuarios u
                 JOIN roles r ON r.id_rol = u.id_rol
                 WHERE u.correo = :c'
            );

            $st->execute([':c' =>$correo]);
            $u =$st->fetch();

            // Verificación de hash incluso si el usuario no existe.
            // Mantiene un tiempo de respuesta similar para no delatar correos inexistentes.
            $hashAComparar =$u['password_hash']
                ?? password_hash(
                    'relleno-tiempo-constante',
                    PASSWORD_BCRYPT,
                    ['cost' => 12]
                );

            // Comprueba si la contraseña ingresada coincide con el hash guardado.
            $passOk = password_verify($pass,$hashAComparar);

            // Si la cuenta existe y sigue dentro de su tiempo de bloqueo, rechaza el acceso.
            if ($u && (int)$u['bloqueado'] === 1) {

                bitacora(
                    (int)$u['id_usuario'],
                    'LOGIN_BLOQUEADO',
                    'Intento durante bloqueo'
                );

                $error = MSG_FALLO;

            // Si el usuario existe, la contraseña coincide y la cuenta está activa, inicia sesión.
            } elseif ($u && $passOk && (int)$u['activo'] === 1) {

                // Reiniciar intentos y registrar acceso exitoso.
                db()->prepare(
                    'UPDATE usuarios
                     SET intentos_fallidos = 0,
                         fecha_bloqueo_hasta = NULL,
                         fecha_ultimo_acceso = NOW()
                     WHERE id_usuario = :id'
                )->execute([':id' => $u['id_usuario']]);

                // Actualizar hash si requiere una nueva configuración.
                if (
                    password_needs_rehash(
                        $u['password_hash'],
                        PASSWORD_BCRYPT,
                        ['cost' => 12]
                    )
                ) {
                    db()->prepare(
                        'UPDATE usuarios
                         SET password_hash = :h
                         WHERE id_usuario = :id'
                    )->execute([
                        ':h' => password_hash(
                            $pass,
                            PASSWORD_BCRYPT,
                            ['cost' => 12]
                        ),
                        ':id' => $u['id_usuario']
                    ]);
                }

                // Renovar sesión para evitar que se reutilice el identificador anterior.
                session_regenerate_id(true);

                // Guarda los datos básicos del usuario en la sesión activa.
                $_SESSION['id_usuario'] = (int)$u['id_usuario'];$_SESSION['nombre'] = $u['nombre'];$_SESSION['rol'] = $u['nombre_rol'];$_SESSION['ultima_actividad'] = time();

                // Limpia el token CSRF usado en este envío.
                unset($_SESSION['csrf']);

                // Registra el inicio de sesión exitoso y redirige al panel principal.
                bitacora((int)$u['id_usuario'], 'LOGIN_OK');

                redirigir('panel.php');

            } else {

                // Si el correo pertenece a un usuario registrado pero no se pudo completar el acceso.
                if ($u) {

                    // Si la cuenta está desactivada, solo registra el evento sin sumar intentos.
                    if ((int)$u['activo'] === 0) {

                        bitacora(
                            (int)$u['id_usuario'],
                            'LOGIN_CUENTA_INACTIVA'
                        );

                    } else {

                        // Reiniciar conteo si el bloqueo anterior venció.
                        $previos = (int)$u['bloqueo_vencido'] === 1
                            ? 0
                            : (int)$u['intentos_fallidos'];

                        $nuevos =$previos + 1;

                        // Bloquea la cuenta si se alcanzó el límite de intentos fallidos.
                        if ($nuevos >=$maxIntentos) {

                            db()->prepare(
                                "UPDATE usuarios
                                 SET intentos_fallidos = 0,
                                     fecha_bloqueo_hasta =
                                     DATE_ADD(NOW(), INTERVAL {$minBloqueo} MINUTE)
                                 WHERE id_usuario = :id"
                            )->execute([
                                ':id' => $u['id_usuario']
                            ]);

                            bitacora(
                                (int)$u['id_usuario'],
                                'CUENTA_BLOQUEADA',
                                "{$minBloqueo} minutos"
                            );

                        // Si aún no llega al límite, guarda el nuevo número de intentos fallidos.
                        } else {

                            db()->prepare(
                                'UPDATE usuarios
                                 SET intentos_fallidos = :n,
                                     fecha_bloqueo_hasta = NULL
                                 WHERE id_usuario = :id'
                            )->execute([
                                ':n' => $nuevos,
                                ':id' => $u['id_usuario']
                            ]);

                            bitacora(
                                (int)$u['id_usuario'],
                                'LOGIN_FALLIDO',
                                "Intento {$nuevos}"
                            );
                        }
                    }

                // Si el correo no existe en la tabla de usuarios, registra el intento fallido.
                } else {

                    bitacora(
                        null,
                        'LOGIN_FALLIDO',
                        'Correo no registrado'
                    );
                }

                // Asigna el mensaje general para no revelar el motivo exacto del fallo.
                $error = MSG_FALLO;
            }

        } catch (PDOException $ex) {

            // Guarda el detalle técnico en el registro del servidor sin mostrarlo al usuario.
            error_log('Error en login: ' . $ex->getMessage());$error = 'No se pudo iniciar sesión. Inténtalo más tarde.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <title>Iniciar sesión | Biblioteca</title>

    <!-- Ícono de pestaña y hoja de estilos principal de la aplicación. -->
    <link rel="icon" type="image/svg+xml" href="assets/img/logo.svg">
    <link rel="stylesheet" href="assets/css/estilos.css">
</head>

<body class="auth">

<!-- ANIMACIÓN DE CARGA TEMÁTICA DE BIBLIOTECA -->
<div id="biblio-preloader" class="biblio-preloader" role="status" aria-live="polite" aria-label="Cargando biblioteca">
    <div class="biblio-preloader-contenido">
        <div class="libro-animado" aria-hidden="true">
            <span class="libro-tapa"></span>
            <span class="libro-pagina pagina-1"></span>
            <span class="libro-pagina pagina-2"></span>
            <span class="libro-pagina pagina-3"></span>
        </div>
        <p class="biblio-preloader-titulo">BIBLIOTECA</p>
        <p class="biblio-preloader-texto">Preparando el acceso al catálogo...</p>
    </div>
</div>

<!-- Contenedor principal dividido en panel informativo y formulario de acceso. -->
<div class="auth-caja">

    <!-- PANEL DE IDENTIDAD TECNOLÓGICA -->
    <aside class="auth-lado">

        <!-- Logotipo y nombre del sistema. -->
        <div class="marca">

            <div class="marca-icono">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21z"/>
                    <path d="M4 5.5V21M8 7h8M8 11h8"/>
                </svg>
            </div>

            <div>
                <strong>BIBLIOTECA</strong>
                <span>GESTIÓN INTELIGENTE</span>
            </div>

        </div>

        <!-- Mensaje de presentación de la plataforma. -->
        <div class="texto-lado">

            <span class="etiqueta-tecnica">
                PLATAFORMA DIGITAL
            </span>

            <h2>
                El conocimiento<br>
                en un solo lugar.
            </h2>

            <p>
                Administra, consulta y organiza los recursos
                bibliotecarios mediante una plataforma
                centralizada, intuitiva y segura.
            </p>

        </div>

        <!-- ILUSTRACIÓN TECNOLÓGICA -->
        <div class="grafico-tecnologico" aria-hidden="true">

            <div class="anillo anillo-uno"></div>
            <div class="anillo anillo-dos"></div>

            <div class="nucleo">
                <svg viewBox="0 0 24 24">
                    <path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21z"/>
                    <path d="M4 5.5V21M8 7h8M8 11h8"/>
                </svg>
            </div>

            <span class="nodo nodo-uno"></span>
            <span class="nodo nodo-dos"></span>
            <span class="nodo nodo-tres"></span>

            <span class="linea linea-uno"></span>
            <span class="linea linea-dos"></span>

        </div>

        <!-- Pie decorativo del panel izquierdo. -->
        <div class="lado-pie">
            <span>ACCESO INSTITUCIONAL</span>
            <span>PLATAFORMA · 01</span>
        </div>

    </aside>

    <!-- FORMULARIO DE ACCESO -->
    <main class="auth-form">

        <!-- Encabezado superior del área del formulario. -->
        <div class="form-superior">

            <span class="etiqueta-form">
                CUENTA INSTITUCIONAL
            </span>


        </div>

        <!-- Título y subtítulo del formulario de ingreso. -->
        <div class="form-titulo">

            <h1>Iniciar sesión</h1>

            <p>
                Ingresa tus credenciales para acceder a la plataforma.
            </p>

        </div>

        <!-- Muestra avisos generales si existen (por ejemplo, tras cerrar sesión). -->
        <?php if ($mensaje): ?>
            <p class="alerta ok"><?= e($mensaje) ?></p>
        <?php endif; ?>

        <!-- Muestra el mensaje de error si falló el inicio de sesión o la validación. -->
        <?php if ($error): ?>
            <p class="alerta error"><?= e($error) ?></p>
        <?php endif; ?>

        <!-- Contenedor donde JavaScript muestra errores detectados antes de enviar. -->
        <div id="errores-cliente" class="alerta error" hidden></div>

        <!-- novalidate delega la validación visual a los scripts; data-captcha-form activa el modal de captcha. -->
        <form method="post" novalidate data-captcha-form="login">

            <!-- Token oculto para comprobar que el envío proviene de este formulario. -->
            <input
                type="hidden"
                name="csrf"
                value="<?= e(csrf_token()) ?>"
            >

            <!-- Campo para ingresar el correo electrónico del usuario. -->
            <label for="correo">Correo electrónico</label>

            <div class="campo">

                <svg class="icono" viewBox="0 0 24 24" aria-hidden="true">
                    <rect x="3" y="5" width="18" height="14" rx="2"/>
                    <path d="m3 7 9 6 9-6"/>
                </svg>

                <!-- Conserva el correo escrito si hubo un error y el usuario reintenta. -->
                <input
                    id="correo"
                    name="correo"
                    type="email"
                    maxlength="254"
                    required
                    autofocus
                    autocomplete="username"
                    placeholder="nombre@correo.com"
                    value="<?= e($correo) ?>"
                >

            </div>

            <!-- Campo para ingresar la contraseña y botón para alternar su visibilidad. -->
            <label for="password">Contraseña</label>

            <div class="campo con-ojo">

                <svg class="icono" viewBox="0 0 24 24" aria-hidden="true">
                    <rect x="5" y="11" width="14" height="9" rx="2"/>
                    <path d="M8 11V8a4 4 0 0 1 8 0v3"/>
                </svg>

                <input
                    id="password"
                    name="password"
                    type="password"
                    maxlength="72"
                    required
                    autocomplete="current-password"
                    placeholder="Ingresa tu contraseña"
                >

                <!-- Botón controlado por login.js para alternar entre ver y ocultar la contraseña. -->
                <button
                    type="button"
                    class="ojo"
                    data-objetivo="password"
                    aria-label="Mostrar contraseña"
                    aria-pressed="false"
                >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/>
                        <circle cx="12" cy="12" r="3"/>
                    </svg>
                </button>

            </div>

            <!-- Botón principal para iniciar el proceso de acceso. -->
            <button type="submit">
                Acceder a la plataforma
                <span aria-hidden="true">→</span>
            </button>

        </form>

        <!-- Enlaces hacia registro y recuperación de contraseña. -->
        <p class="pie">
            ¿No tienes cuenta?
            <a href="registro.php">Crear una cuenta</a>
        </p>
        <p class="pie">
            <a href="recuperar.php">¿Olvidaste tu contraseña?</a>
        </p>

        <!-- Pie inferior del formulario. -->
        <div class="form-pie">
            <span>© Sistema de Gestión Bibliotecaria</span>
            <span>Acceso protegido</span>
        </div>

    </main>

</div>

<!-- Incluye la ventana emergente de verificación por captcha. -->
<?php require __DIR__ . '/captcha_modal.php'; ?>

<!-- Scripts para mostrar/ocultar contraseña, validar/enviar captcha y animar la carga inicial. -->
<script src="assets/js/login.js"></script>
<script src="assets/js/captcha_modal.js"></script>
<script src="assets/js/preloader.js"></script>

</body>
</html>