// Aísla las variables del archivo para evitar conflictos con otros scripts del proyecto.
(function () {
    'use strict';

    // Solo actúa en el formulario específico de recuperación de contraseña con captcha.
    var form = document.querySelector('form[data-captcha-form="recuperar"]');
    if (!form) { return; }

    var correoInput = form.querySelector('#correo');
    var btnSubmit = form.querySelector('button[type="submit"]');
    var cajaErrores = document.getElementById('errores-cliente');
    var REGEX_CORREO = /^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$/;

    // Recuerda la última consulta hecha al servidor para no repetir peticiones innecesarias.
    var ultimoCorreoConsultado = '';
    var correoValidoEnBd = false;
    var consultando = false;
    var timerDebounce = null;

    if (!correoInput || !btnSubmit) { return; }

    // Muestra un mensaje de error en pantalla o lo oculta si está vacío.
    function mostrarMensajeError(msg) {
        if (!cajaErrores) { return; }
        if (!msg) {
            cajaErrores.hidden = true;
            cajaErrores.textContent = '';
            return;
        }
        cajaErrores.hidden = false;
        cajaErrores.textContent = msg;
    }

    // Consulta al servidor si el correo existe en la base de datos y actualiza el estado del botón.
    function comprobarCorreoEnServidor(correo) {
        consultando = true;
        btnSubmit.disabled = true;

        var datos = new URLSearchParams();
        datos.set('correo', correo);

        return fetch('verificar_correo_recuperacion.php', {
            method: 'POST',
            body: datos,
            credentials: 'same-origin'
        })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                ultimoCorreoConsultado = correo;
                if (res && res.ok && res.existe) {
                    correoValidoEnBd = true;
                    mostrarMensajeError('');
                    btnSubmit.disabled = false;
                } else {
                    correoValidoEnBd = false;
                    mostrarMensajeError((res && res.mensaje) || 'Este correo no está registrado.');
                    btnSubmit.disabled = true;
                }
                return correoValidoEnBd;
            })
            .catch(function () {
                correoValidoEnBd = false;
                mostrarMensajeError('No se pudo verificar el correo. Inténtalo de nuevo.');
                btnSubmit.disabled = false;
                return false;
            })
            .finally(function () {
                consultando = false;
            });
    }

    // Revisa el correo mientras se escribe y espera 300 ms antes de consultar al servidor.
    function evaluarCambio() {
        var correo = correoInput.value.trim().toLowerCase();

        // Cancela una consulta pendiente si el usuario sigue tecleando.
        if (timerDebounce) {
            window.clearTimeout(timerDebounce);
        }

        if (correo === '') {
            ultimoCorreoConsultado = '';
            correoValidoEnBd = false;
            mostrarMensajeError('');
            btnSubmit.disabled = false;
            return;
        }

        if (!REGEX_CORREO.test(correo) || correo.length > 254) {
            ultimoCorreoConsultado = correo;
            correoValidoEnBd = false;
            mostrarMensajeError('Escribe un correo válido (con @ y extensión, ej. nombre@correo.com).');
            btnSubmit.disabled = true;
            return;
        }

        // Reutiliza el resultado previo si el correo no ha cambiado.
        if (correo === ultimoCorreoConsultado) {
            mostrarMensajeError(correoValidoEnBd ? '' : 'Este correo no está registrado en el sistema.');
            btnSubmit.disabled = !correoValidoEnBd;
            return;
        }

        // Espera breve para no lanzar peticiones por cada letra escrita.
        timerDebounce = window.setTimeout(function () {
            comprobarCorreoEnServidor(correo);
        }, 300);
    }

    correoInput.addEventListener('input', evaluarCambio);
    // Verifica de inmediato al salir del campo si aún no se había consultado ese correo.
    correoInput.addEventListener('blur', function () {
        if (timerDebounce) {
            window.clearTimeout(timerDebounce);
        }
        var correo = correoInput.value.trim().toLowerCase();
        if (correo !== '' && REGEX_CORREO.test(correo) && correo.length <= 254 && correo !== ultimoCorreoConsultado) {
            comprobarCorreoEnServidor(correo);
        }
    });

    // Fase de captura (true): corre ANTES que captcha_modal.js para impedir abrir el modal si no existe
    form.addEventListener('submit', function (ev) {
        if (consultando) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            return;
        }

        var correo = correoInput.value.trim().toLowerCase();

        if (correo === '' || !REGEX_CORREO.test(correo) || correo.length > 254) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            correoValidoEnBd = false;
            btnSubmit.disabled = true;
            mostrarMensajeError('Escribe un correo válido (con @ y extensión, ej. nombre@correo.com).');
            return;
        }

        if (correo === ultimoCorreoConsultado && !correoValidoEnBd) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            btnSubmit.disabled = true;
            mostrarMensajeError('Este correo no está registrado en el sistema. No se puede enviar el código.');
            return;
        }

        // Si el correo aún no se comprobó, lo verifica antes de permitir enviar el formulario.
        if (correo !== ultimoCorreoConsultado) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            comprobarCorreoEnServidor(correo).then(function (existe) {
                if (existe) {
                    form.requestSubmit();
                }
            });
        }
    }, true);
})();