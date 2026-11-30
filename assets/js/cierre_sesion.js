// Aísla las variables del archivo para evitar conflictos con otros scripts del proyecto.
(function () {
    'use strict';

    // Envía un aviso rápido al servidor para cerrar la sesión cuando se abandona la página.
    function notificarCierre() {
        // Comprueba que el navegador soporte esta función diseñada para avisos al salir.
        if (navigator.sendBeacon) {
            navigator.sendBeacon('cerrar_pestana.php');
        }
    }

    // Se activa cuando el usuario sale de la página, cierra la pestaña o navega a otro lado.
    window.addEventListener('pagehide', function (ev) {
        // Solo notifica si la página no queda guardada en memoria para volver rápido atrás.
        if (!ev.persisted) {
            notificarCierre();
        }
    });
})();