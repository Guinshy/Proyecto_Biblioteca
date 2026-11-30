// Aísla las variables del archivo para evitar conflictos con otros scripts del proyecto.
(function () {
    'use strict';

    // Solo continúa si la página actual contiene un formulario preparado para usar captcha.
    var form = document.querySelector('form[data-captcha-form]');
    if (!form) { return; }

    var contexto = form.getAttribute('data-captcha-form');
    var cajaErrores = document.getElementById('errores-cliente');
    var fondo = document.getElementById('captcha-fondo');
    var imagen = document.getElementById('captcha-imagen');
    var campo = document.getElementById('captcha-codigo');
    var errorModal = document.getElementById('captcha-error');
    var btnVerificar = document.getElementById('captcha-verificar');
    var btnCancelar = document.getElementById('captcha-cancelar');
    var btnRecargar = document.getElementById('captcha-recargar');
    var enviado = false;

    // Mismo criterio que el servidor: texto@dominio.extension
    var REGEX_CORREO = /^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$/;

    // Obtiene de forma segura el valor actual de un campo dentro del formulario.
    function valor(nombre) {
        var el = form.elements[nombre];
        return el ? el.value : '';
    }

    // Valida los datos del formulario antes de mostrar el captcha, aplicando reglas distintas si es registro.
    function validar() {
        var errores = [];
        var correo = valor('correo').trim();

        if (contexto === 'registro') {
            var nombre = valor('nombre').trim();
            var pass = valor('password');
            if (nombre === '' || nombre.length > 100) {
                errores.push('El nombre es obligatorio (máximo 100 caracteres).');
            }
            if (!REGEX_CORREO.test(correo) || correo.length > 254) {
                errores.push('El correo no es válido. Debe tener @ y una extensión (ej. nombre@correo.com).');
            }
            if (valor('rol') === '') {
                errores.push('Selecciona un rol.');
            }
            // Comprueba longitud y tipos de caracteres requeridos en la contraseña.
            if (pass.length < 8 || pass.length > 72) {
                errores.push('La contraseña debe tener entre 8 y 72 caracteres.');
            } else if (!/[A-Z]/.test(pass)) {
                errores.push('La contraseña debe incluir al menos 1 letra mayúscula.');
            } else if (!/\d/.test(pass)) {
                errores.push('La contraseña debe incluir al menos 1 número.');
            } else if (!/[^A-Za-z0-9]/.test(pass)) {
                errores.push('La contraseña debe incluir al menos 1 símbolo.');
            }
            if (pass !== valor('password2')) {
                errores.push('Las contraseñas no coinciden.');
            }
        } else {
            if (!REGEX_CORREO.test(correo)) {
                errores.push('Escribe un correo válido (con @ y extensión, ej. nombre@correo.com).');
            }
            // Solo exigir contraseña si el formulario actual tiene campo password
            if (form.elements['password'] && valor('password') === '') {
                errores.push('Escribe tu contraseña.');
            }
        }
        return errores;
    }

    // Dibuja la lista de errores en pantalla y oculta la caja si no hay ninguno.
    function mostrarErrores(errores) {
        cajaErrores.textContent = '';
        errores.forEach(function (msg) {
            var p = document.createElement('div');
            p.textContent = msg;
            cajaErrores.appendChild(p);
        });
        cajaErrores.hidden = errores.length === 0;
    }

    // Solicita una imagen nueva del captcha y limpia el campo de texto.
    function cargarImagen() {
        // Agrega la hora actual para evitar que el navegador muestre una imagen repetida en caché.
        imagen.src = 'captcha.php?r=' + Date.now();
        campo.value = '';
    }

    // Prepara y muestra la ventana emergente del captcha enfocando el campo de código.
    function abrirModal() {
        errorModal.hidden = true;
        cargarImagen();
        fondo.hidden = false;
        campo.focus();
    }

    // Oculta la ventana emergente del captcha y limpia cualquier aviso de error.
    function cerrarModal() {
        fondo.hidden = true;
        errorModal.hidden = true;
    }

    // Envía el código ingresado al servidor y decide si se envía el formulario o se reintenta.
    function verificar() {
        var codigo = campo.value.trim();
        if (codigo === '') {
            errorModal.textContent = 'Escribe el código de la imagen.';
            errorModal.hidden = false;
            campo.focus();
            return;
        }
        btnVerificar.disabled = true;

        var datos = new URLSearchParams();
        datos.set('csrf', valor('csrf'));
        datos.set('captcha', codigo);
        datos.set('contexto', contexto);

        fetch('verificar_captcha.php', {
            method: 'POST',
            body: datos,
            credentials: 'same-origin'
        })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (res.ok) {
                    // Captcha correcto: ahora sí se envía el formulario.
                    enviado = true;
                    cerrarModal();
                    form.submit();
                    return;
                }
                // Captcha incorrecto: se queda la ventana, con imagen nueva, para reintentar.
                errorModal.textContent = res.mensaje || 'Código incorrecto. Inténtalo de nuevo.';
                errorModal.hidden = false;
                cargarImagen();
                campo.focus();
            })
            .catch(function () {
                errorModal.textContent = 'No se pudo verificar. Revisa tu conexión e inténtalo de nuevo.';
                errorModal.hidden = false;
            })
            // Reactiva el botón al terminar la petición, haya sido exitosa o con error.
            .then(function () { btnVerificar.disabled = false; });
    }

    // Detiene el envío inicial para validar los campos y abrir el captcha si todo es correcto.
    form.addEventListener('submit', function (ev) {
        if (enviado) { return; }
        ev.preventDefault();
        var errores = validar();
        mostrarErrores(errores);
        if (errores.length === 0) {
            abrirModal();
        }
    });

    btnVerificar.addEventListener('click', verificar);
    btnCancelar.addEventListener('click', cerrarModal);
    btnRecargar.addEventListener('click', function () { cargarImagen(); campo.focus(); });
    // Permite verificar el captcha presionando Enter sin enviar el formulario antes de tiempo.
    campo.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') { ev.preventDefault(); verificar(); }
    });
    // Permite cerrar la ventana del captcha con Escape solo cuando está visible.
    document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && !fondo.hidden) { cerrarModal(); }
    });
})();