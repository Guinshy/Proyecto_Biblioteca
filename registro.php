<?php
// Exige tipos de datos exactos en este archivo.
declare(strict_types=1);
// Carga las funciones de sesión, seguridad y base de datos.
require __DIR__ . '/seguridad.php';

// Si el usuario ya inició sesión, lo redirige directo al panel.
if (!empty($_SESSION['id_usuario'])) {
    redirigir('panel.php');
}

// Prepara listas vacías, campos iniciales y el límite de intentos para el código de verificación.
$errores = [];
$nombre = '';
$correo = '';
$rolElegido = '';
$maxIntentosCodigo = (int)($config['correo']['max_intentos_codigo'] ?? 5);

// Cancelar verificación pendiente y volver al formulario
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['accion'] ?? '') === 'cancelar_verificacion') {
    // Revisa que la petición provenga de un formulario válido de la página.
    if (!csrf_valido()) {
        http_response_code(400);
        $errores[] = 'Solicitud inválida. Recarga la página e inténtalo de nuevo.';
    } else {
        // Borra los datos temporales del registro y recarga la pantalla inicial.
        unset($_SESSION['pendiente_registro']);
        redirigir('registro.php');
    }
}

// Reenviar código de verificación
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['accion'] ?? '') === 'reenviar_codigo') {
    if (!csrf_valido()) {
        http_response_code(400);
        $errores[] = 'Solicitud inválida. Recarga la página e inténtalo de nuevo.';
    } elseif (empty($_SESSION['pendiente_registro']) || !is_array($_SESSION['pendiente_registro'])) {
        $errores[] = 'No hay una solicitud de registro pendiente.';
    } else {
        $pend = $_SESSION['pendiente_registro'];
        $nuevoCodigo = generar_codigo_verificacion();
        $expMin = (int)($config['correo']['minutos_expiracion'] ?? 10);

        // Genera un código nuevo y reinicia el tiempo de espera y el contador de intentos.
        $_SESSION['pendiente_registro']['codigo'] = $nuevoCodigo;
        $_SESSION['pendiente_registro']['expira'] = time() + ($expMin * 60);
        $_SESSION['pendiente_registro']['intentos'] = 0;

        // Envía el nuevo código al correo y anota el reenvío en la bitácora.
        if (enviar_codigo_correo($pend['correo'], 'Código de verificación de cuenta', $nuevoCodigo, 'crear tu cuenta')) {
            bitacora(null, 'CODIGO_REGISTRO_REENVIADO', $pend['correo']);
            flash('Se envió un nuevo código de verificación a tu correo.');
            redirigir('registro.php');
        } else {
            $errores[] = 'No se pudo reenviar el código de verificación. Inténtalo más tarde.';
        }
    }
}

// Validar código ingresado y crear el usuario en la BD
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['accion'] ?? '') === 'verificar_codigo') {
    if (!csrf_valido()) {
        http_response_code(400);
        $errores[] = 'Solicitud inválida. Recarga la página e inténtalo de nuevo.';
    } elseif (empty($_SESSION['pendiente_registro']) || !is_array($_SESSION['pendiente_registro'])) {
        $errores[] = 'La sesión de verificación expiró. Completa el registro nuevamente.';
    } else {
        $pend = $_SESSION['pendiente_registro'];
        $codigoIngresado = trim((string)($_POST['codigo_verificacion'] ?? ''));

        // Comprueba que el código no haya caducado ni superado el límite de intentos.
        if (time() > (int)($pend['expira'] ?? 0)) {
            unset($_SESSION['pendiente_registro']);
            $errores[] = 'El código de verificación ha expirado. Completa el registro nuevamente.';
        } elseif ((int)($pend['intentos'] ?? 0) >= $maxIntentosCodigo) {
            unset($_SESSION['pendiente_registro']);
            bitacora(null, 'CODIGO_REGISTRO_BLOQUEADO', (string)($pend['correo'] ?? ''));
            $errores[] = 'Se excedió el número máximo de intentos. Completa el registro nuevamente.';
        // Revisa que el código tenga 6 dígitos y coincida con el enviado.
        } elseif (!preg_match('/^\d{6}$/', $codigoIngresado) || !hash_equals((string)$pend['codigo'], $codigoIngresado)) {
            $_SESSION['pendiente_registro']['intentos'] = (int)($pend['intentos'] ?? 0) + 1;
            $restantes = $maxIntentosCodigo - (int)$_SESSION['pendiente_registro']['intentos'];
            bitacora(null, 'CODIGO_REGISTRO_FALLIDO', (string)($pend['correo'] ?? ''));
            $errores[] = $restantes > 0
                ? "Código incorrecto. Te quedan {$restantes} intento(s)."
                : 'Código incorrecto. Se agotaron los intentos; inicia el registro de nuevo.';
        } else {
            // Código válido: insertar en usuarios respetando esquema y triggers de equipo_4
            try {
                // Busca el identificador del rol elegido antes de guardar la cuenta.
                $pdo = db();
                $st = $pdo->prepare('SELECT id_rol FROM roles WHERE nombre_rol = :n');
                $st->execute([':n' => $pend['rol']]);
                $idRol = $st->fetchColumn();

                if ($idRol === false) {
                    unset($_SESSION['pendiente_registro']);
                    $errores[] = 'Rol no permitido.';
                } else {
                    // Inserta el nuevo usuario usando los datos guardados durante el primer paso.
                    $ins = $pdo->prepare(
                        'INSERT INTO usuarios (nombre, correo, password_hash, id_rol)
                         VALUES (:n, :c, :h, :r)'
                    );
                    $ins->execute([
                        ':n' => $pend['nombre'],
                        ':c' => $pend['correo'],
                        ':h' => $pend['password_hash'],
                        ':r' => (int)$idRol,
                    ]);
                    // Limpia los datos pendientes, registra la creación y lleva al inicio de sesión.
                    $nuevoId = (int)$pdo->lastInsertId();
                    unset($_SESSION['pendiente_registro']);
                    bitacora($nuevoId, 'REGISTRO', 'Rol: ' . $pend['rol'] . ' (correo verificado)');
                    flash('Cuenta creada. Ya puedes iniciar sesión.');
                    redirigir('login.php');
                }
            } catch (PDOException $ex) {
                // El código 23000 indica duplicidad (por ejemplo, si el correo ya fue registrado).
                if ($ex->getCode() === '23000') {
                    unset($_SESSION['pendiente_registro']);
                    $errores[] = 'Ese correo ya está registrado.';
                } else {
                    error_log('Error en registro al verificar código: ' . $ex->getMessage());
                    $errores[] = 'No se pudo completar el registro. Inténtalo más tarde.';
                }
            }
        }
    }
}

// Paso 1: validar datos del formulario inicial y enviar código al correo
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['accion'] ?? 'crear') === 'crear') {
    if (!csrf_valido()) {
        http_response_code(400);
        $errores[] = 'Solicitud inválida. Recarga la página e inténtalo de nuevo.';
    } else {
        // Toma y limpia los datos escritos en el formulario de registro.
        $nombre = trim((string)($_POST['nombre'] ?? ''));
        $correo = strtolower(trim((string)($_POST['correo'] ?? '')));
        $pass = (string)($_POST['password'] ?? '');
        $pass2 = (string)($_POST['password2'] ?? '');
        $rolElegido = (string)($_POST['rol'] ?? '');

        // Revisa captcha, campos obligatorios, reglas de contraseña y rol permitido.
        if (!captcha_aprobado()) {
            $errores[] = 'Debes resolver el captcha para registrarte.';
        }
        if ($nombre === '' || mb_strlen($nombre) > 100) {
            $errores[] = 'El nombre es obligatorio (máximo 100 caracteres).';
        }
        if (!correo_valido($correo)) {
            $errores[] = 'El correo no es válido. Debe tener @ y un dominio con extensión (ej. nombre@correo.com).';
        }
        if (strlen($pass) < 8 || strlen($pass) > 72) {
            $errores[] = 'La contraseña debe tener entre 8 y 72 caracteres.';
        } elseif (!preg_match('/[A-Z]/', $pass)) {
            $errores[] = 'La contraseña debe incluir al menos 1 letra mayúscula.';
        } elseif (!preg_match('/\d/', $pass)) {
            $errores[] = 'La contraseña debe incluir al menos 1 número.';
        } elseif (!preg_match('/[^A-Za-z0-9]/', $pass)) {
            $errores[] = 'La contraseña debe incluir al menos 1 símbolo.';
        }
        if ($pass !== $pass2) {
            $errores[] = 'Las contraseñas no coinciden.';
        }
        if (!in_array($rolElegido, $config['roles_autoregistro'], true)) {
            $errores[] = 'Rol no permitido.';
        }

        // Si los datos pasan las validaciones, revisa rol y disponibilidad del correo en la base de datos.
        if (!$errores) {
            try {
                $stRol = db()->prepare('SELECT id_rol FROM roles WHERE nombre_rol = :n');
                $stRol->execute([':n' => $rolElegido]);
                $idRol = $stRol->fetchColumn();

                if ($idRol === false) {
                    $errores[] = 'Rol no permitido.';
                } else {
                    // Verifica que el correo no esté ocupado antes de enviar el código.
                    $stCorreo = db()->prepare('SELECT 1 FROM usuarios WHERE correo = :c LIMIT 1');
                    $stCorreo->execute([':c' => $correo]);

                    if ($stCorreo->fetchColumn() !== false) {
                        $errores[] = 'Ese correo ya está registrado.';
                    } else {
                        // Guarda temporalmente los datos y la contraseña cifrada hasta confirmar el correo.
                        $codigo = generar_codigo_verificacion();
                        $expMin = (int)($config['correo']['minutos_expiracion'] ?? 10);
                        $hash = password_hash($pass, PASSWORD_BCRYPT, ['cost' => 12]);

                        $_SESSION['pendiente_registro'] = [
                            'nombre'        => $nombre,
                            'correo'        => $correo,
                            'password_hash' => $hash,
                            'rol'           => $rolElegido,
                            'codigo'        => $codigo,
                            'expira'        => time() + ($expMin * 60),
                            'intentos'      => 0,
                        ];

                        // Envía el código por correo; si falla el envío, borra la solicitud temporal.
                        if (enviar_codigo_correo($correo, 'Código de verificación de cuenta', $codigo, 'crear tu cuenta')) {
                            bitacora(null, 'CODIGO_REGISTRO_ENVIADO', $correo);
                            flash("Enviamos un código de 6 dígitos a {$correo}. Ingrésalo para activar tu cuenta.");
                            redirigir('registro.php');
                        } else {
                            unset($_SESSION['pendiente_registro']);
                            $errores[] = 'No se pudo enviar el código de verificación a tu correo. Inténtalo más tarde.';
                        }
                    }
                }
            } catch (PDOException $ex) {
                error_log('Error al preparar registro: ' . $ex->getMessage());
                $errores[] = 'No se pudo completar el registro. Inténtalo más tarde.';
            }
        }
    }
}

// Alterna entre la pantalla para ingresar el código (paso 2) y el formulario de datos (paso 1).
$pendienteActivo = !empty($_SESSION['pendiente_registro']) && is_array($_SESSION['pendiente_registro']);
$correoPendiente = $pendienteActivo ? (string)($_SESSION['pendiente_registro']['correo'] ?? '') : '';
$mensajeFlash = flash();
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Registro · Biblioteca</title>
    <!-- Ícono de pestaña y hoja de estilos de la aplicación. -->
    <link rel="icon" type="image/svg+xml" href="assets/img/logo.svg">
    <link rel="stylesheet" href="assets/css/estilos.css">
</head>
<body class="auth">
<div class="auth-caja">
    <!-- Panel izquierdo con identidad del sistema, invitación y dibujo decorativo. -->
    <aside class="auth-lado">
        <div class="marca"><img src="assets/img/logo.svg" alt="" width="42" height="42"> Biblioteca</div>
        <div class="texto-lado">
            <h2>Crea tu cuenta</h2>
            <p>Regístrate como alumno o profesor para consultar el catálogo de la biblioteca.</p>
        </div>
        <img class="ilustracion" src="assets/img/libros.svg" alt="" width="300" height="178">
    </aside>
    <main class="auth-form">
        <!-- Vista del paso 2: confirmar el código enviado por correo -->
        <?php if ($pendienteActivo): ?>
            <h1>Verificar correo</h1>
            <p class="sub">Ingresa el código de 6 dígitos enviado a <strong><?= e($correoPendiente) ?></strong>.</p>

            <!-- Muestra mensajes de confirmación o errores ocurridos al validar el código. -->
            <?php if ($mensajeFlash): ?>
                <p class="alerta ok"><?= e($mensajeFlash) ?></p>
            <?php endif; ?>
            <?php foreach ($errores as $err): ?>
                <p class="alerta error"><?= e($err) ?></p>
            <?php endforeach; ?>

            <!-- Formulario para ingresar el código de 6 dígitos y terminar de crear la cuenta. -->
            <form method="post" autocomplete="off" novalidate>
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="accion" value="verificar_codigo">

                <label for="codigo_verificacion">Código de verificación</label>
                <div class="campo">
                    <input id="codigo_verificacion" name="codigo_verificacion" class="codigo-verificacion" type="text" inputmode="numeric" maxlength="6" pattern="\d{6}" required autofocus placeholder="000000">
                </div>

                <button type="submit">Confirmar y crear cuenta</button>
            </form>

            <!-- Acciones para pedir otro código o regresar a editar los datos -->
            <form method="post" novalidate>
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="accion" value="reenviar_codigo">
                <button type="submit" class="secundario">Reenviar código</button>
            </form>

            <form method="post" novalidate>
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="accion" value="cancelar_verificacion">
                <button type="submit" class="boton-enlace">Cambiar datos o correo</button>
            </form>
        <!-- Vista del paso 1: llenar datos iniciales de registro -->
        <?php else: ?>
            <h1>Crear cuenta</h1>
            <p class="sub">Completa tus datos para registrarte.</p>

            <!-- Muestra avisos o errores del primer paso de registro. -->
            <?php if ($mensajeFlash): ?>
                <p class="alerta ok"><?= e($mensajeFlash) ?></p>
            <?php endif; ?>
            <?php foreach ($errores as $err): ?>
                <p class="alerta error"><?= e($err) ?></p>
            <?php endforeach; ?>

            <!-- Contenedor donde JavaScript muestra errores detectados antes de enviar. -->
            <div id="errores-cliente" class="alerta error" hidden></div>

            <!-- Formulario inicial de registro protegido con token y ventana de captcha. -->
            <form method="post" autocomplete="off" novalidate data-captcha-form="registro">
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="accion" value="crear">

                <label for="nombre">Nombre</label>
                <div class="campo">
                    <svg class="icono" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 4-6 8-6s8 2 8 6"/></svg>
                    <input id="nombre" name="nombre" type="text" maxlength="100" required placeholder="Tu nombre completo" value="<?= e($nombre) ?>">
                </div>

                <label for="correo">Correo</label>
                <div class="campo">
                    <svg class="icono" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>
                    <input id="correo" name="correo" type="email" maxlength="254" required placeholder="nombre@correo.com" value="<?= e($correo) ?>">
                </div>

                <label for="rol">Rol</label>
                <div class="campo">
                    <svg class="icono" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M14 10h4M14 14h4M6 17c.5-2 5.5-2 6 0"/></svg>
                    <select id="rol" name="rol" required>
                        <option value="">Selecciona…</option>
                        <!-- Carga solo los roles permitidos para autorregistro desde la configuración. -->
                        <?php foreach ($config['roles_autoregistro'] as $r): ?>
                            <option value="<?= e($r) ?>" <?= $r === $rolElegido ? 'selected' : '' ?>><?= e(ucfirst($r)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <label for="password">Contraseña</label>
                <div class="campo con-ojo">
                    <svg class="icono" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>
                    <input id="password" name="password" type="password" minlength="8" maxlength="72" required autocomplete="new-password">
                    <button type="button" class="ojo" data-objetivo="password" aria-label="Mostrar contraseña" aria-pressed="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button>
                </div>

                <!-- Indicadores visuales actualizados en vivo por registro_password.js -->
                <ul id="requisitos-password" class="requisitos-pass" aria-label="Requisitos de contraseña">
                    <li id="req-longitud" class="req-item">
                        <span class="req-indicador" aria-hidden="true">○</span>
                        <span>Al menos 8 caracteres</span>
                    </li>
                    <li id="req-mayuscula" class="req-item">
                        <span class="req-indicador" aria-hidden="true">○</span>
                        <span>Al menos 1 letra mayúscula</span>
                    </li>
                    <li id="req-numero" class="req-item">
                        <span class="req-indicador" aria-hidden="true">○</span>
                        <span>Al menos 1 número</span>
                    </li>
                    <li id="req-simbolo" class="req-item">
                        <span class="req-indicador" aria-hidden="true">○</span>
                        <span>Al menos 1 símbolo</span>
                    </li>
                </ul>

                <label for="password2">Confirmar contraseña</label>
                <div class="campo con-ojo">
                    <svg class="icono" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>
                    <input id="password2" name="password2" type="password" minlength="8" maxlength="72" required autocomplete="new-password">
                    <button type="button" class="ojo" data-objetivo="password2" aria-label="Mostrar contraseña" aria-pressed="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button>
                </div>
                <!-- Aviso en vivo que indica si ambas contraseñas coinciden. -->
                <p id="coincidencia-password" class="estado-coincidencia" aria-live="polite" hidden></p>

                <button type="submit">Registrarme</button>
            </form>
        <?php endif; ?>

        <!-- Enlace para ir a iniciar sesión si ya se cuenta con usuario. -->
        <p class="pie">¿Ya tienes cuenta? <a href="login.php">Inicia sesión</a></p>
    </main>
</div>
<!-- Ventana emergente del captcha y scripts de apoyo en la página. -->
<?php require __DIR__ . '/captcha_modal.php'; ?>
<script src="assets/js/login.js"></script>
<script src="assets/js/captcha_modal.js"></script>
<script src="assets/js/registro_password.js"></script>
</body>
</html>