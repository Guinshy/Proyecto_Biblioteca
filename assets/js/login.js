// Aísla las variables del archivo para evitar conflictos con otros scripts del proyecto.
(function () {
    const forms = document.querySelectorAll('form');
    const erroresBox = document.getElementById('errores-cliente');

    // Muestra o limpia los mensajes de error en pantalla, protegiendo el texto para que no se interprete como código.
    function mostrarErrores(lista) {
        if (!erroresBox) {
            return;
        }
        if (!lista.length) {
            erroresBox.hidden = true;
            erroresBox.textContent = '';
            return;
        }
        erroresBox.hidden = false;
        erroresBox.innerHTML = lista.map(function (msg) {
            return '<div>' + msg.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') + '</div>';
        }).join('');
    }

    // Revisa los formularios que no usan el flujo de captcha antes de permitir su envío.
    forms.forEach(function (form) {
        if (form.dataset.captchaForm) {
            return;
        }

        form.addEventListener('submit', function (ev) {
            const errores = [];
            const correoInput = form.querySelector('#correo');
            const passInput = form.querySelector('#password');

            // Revisa que el correo esté escrito si el campo existe y está activo.
            if (correoInput && !correoInput.disabled) {
                const valCorreo = correoInput.value.trim();
                if (!valCorreo) {
                    errores.push('Ingresa tu correo electrónico.');
                }
            }

            // Solo validar contraseña si el formulario tiene el campo #password presente y visible
            if (passInput && !passInput.disabled && passInput.offsetParent !== null) {
                if (!passInput.value) {
                    errores.push('Escribe tu contraseña.');
                }
            }

            // Detiene el envío si hubo errores o limpia mensajes anteriores si todo está bien.
            if (errores.length > 0) {
                ev.preventDefault();
                mostrarErrores(errores);
            } else {
                mostrarErrores([]);
            }
        });
    });

    // Botones mostrar / ocultar contraseña (data-objetivo)
    // Alterna entre contraseña oculta y texto visible al hacer clic en cada botón con ícono de ojo.
    document.querySelectorAll('button.ojo[data-objetivo]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            const idInput = btn.getAttribute('data-objetivo');
            const input = idInput ? document.getElementById(idInput) : null;
            if (!input) {
                return;
            }
            const esPassword = input.type === 'password';
            input.type = esPassword ? 'text' : 'password';
            btn.classList.toggle('activo', esPassword);
            btn.setAttribute('aria-pressed', esPassword ? 'true' : 'false');
        });
    });
})();