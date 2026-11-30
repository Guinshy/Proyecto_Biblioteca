<?php
// Configuración de la aplicación. NO subir este archivo a repositorios públicos.
return [

    // Datos de conexión a la base de datos local.
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3307,
        'name' => 'equipo_4',
        'user' => 'usuario_equipo_4',
        'pass' => 'V9#mQ7!xR2@kL8$pT5&z',
    ],
    'max_intentos'       => 5,    // intentos fallidos antes de bloquear
    'minutos_bloqueo'    => 15,   // duración del bloqueo
    'sesion_minutos'     => 30,   // inactividad máxima de la sesión
    // Tipos de cuenta permitidos al registrarse por cuenta propia.
    'roles_autoregistro' => ['alumno', 'profesor'],

   
// Configuración para códigos de verificación por correo
'correo' => [
    'remitente'           => 'biblioteca.proyecto4@gmail.com',
    'nombre_remitente'    => 'Sistema de Biblioteca',
    // Tiempo en minutos que dura válido cada código enviado.
    'minutos_expiracion'  => 10,
    // Cantidad máxima de veces que se puede intentar adivinar o escribir el código.
    'max_intentos_codigo' => 5,

    // Datos del servidor de correo para enviar los mensajes.
    'smtp' => [
        'host'     => 'smtp.gmail.com',
        'port'     => 587,
        'user'     => 'biblioteca.proyecto4@gmail.com',
        'pass'     => 'mlttvkejhtavfxgi',
        // Tipo de cifrado usado al enviar el correo.
        'security' => 'tls',
    ],
],

];