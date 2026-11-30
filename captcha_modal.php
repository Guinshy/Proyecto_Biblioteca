<?php /* Ventana emergente del captcha. Se incluye en login.php y registro.php */ ?>
<!-- Fondo oscuro que oculta la ventana hasta que se necesite mostrar el captcha -->
<div id="captcha-fondo" class="modal-fondo" hidden>
    <!-- Cuadro principal de la ventana emergente con atributos para lectores de pantalla -->
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="captcha-titulo">
        <h2 id="captcha-titulo">Verificación</h2>
        <p>Escribe las letras de la imagen para continuar.</p>

        <!-- Imagen del captcha; su ruta se llena desde JavaScript al abrir la ventana -->
        <img id="captcha-imagen" src="" width="240" height="60" alt="Código de verificación">
        <!-- Botón para pedir una imagen nueva sin enviar el formulario -->
        <button type="button" id="captcha-recargar" class="boton-enlace">↻ Otra imagen</button>

        <!-- Campo de texto limitado a 6 caracteres sin autocompletado ni sugerencias previas -->
        <input id="captcha-codigo" type="text" maxlength="6" autocomplete="off" autocapitalize="characters" aria-label="Código de verificación">
        <!-- Párrafo oculto donde se muestra el error si el código es incorrecto -->
        <p id="captcha-error" class="alerta error" hidden></p>

        <!-- Contenedor para los botones de acción de la ventana -->
        <div class="modal-botones">
            <button type="button" id="captcha-cancelar" class="secundario">Cancelar</button>
            <button type="button" id="captcha-verificar">Verificar</button>
        </div>
    </div>
</div>