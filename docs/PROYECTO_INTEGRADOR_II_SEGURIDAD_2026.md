# UniTrack — Proyecto Integrador II
## Seguridad preventiva universitaria, credenciales digitales y control de accesos
**Actualización técnica:** 21 de noviembre de 2026  
**Repositorio fuente:** [Peyman-mxli/unitrack](https://github.com/Peyman-mxli/unitrack)  
**Alcance:** prototipo académico; no constituye implantación oficial de la UPBC.

> Esta documentación se preparó contrastando archivos ejecutables Python, plantillas HTML, JavaScript y pruebas de la rama `main`; no se basa exclusivamente en descripciones antiguas del README. La existencia de una función en el código **no demuestra** que todos sus escenarios estén aprobados en el despliegue local o físico.

## Actualización de arquitectura — 1 de diciembre de 2026

UniTrack pasó del prototipo local a un servicio web en Render (Flask/Gunicorn y HTTPS), con PostgreSQL administrado en Supabase, almacenamiento privado de fotografías y correo transaccional mediante la API HTTPS de Brevo. SQLite sigue disponible para desarrollo aislado. El cambio evita depender del disco temporal de Render y de los puertos SMTP bloqueados en su modalidad gratuita. La autenticación y autorización siguen implementadas en Flask; los movimientos personales QR no constituyen evidencia de presencia física y se separan del control oficial. La migración verificó 30 tablas, 146 registros, 22 secuencias y ocho fotografías privadas en el punto de corte. Se comprobó el inicio de sesión administrativo local sobre PostgreSQL y HTTPS; quedan pendientes la aceptación integral de correo, dispositivos físicos y restauración. [Arquitectura actual y decisiones técnicas](deployment/ONLINE-ARCHITECTURE.md). Los resultados históricos de pruebas se conservan con su fecha original.

## 1. Problema y razón de la propuesta
Una comunidad universitaria necesita confirmar quién solicita ingresar y conservar registros fiables de entradas y salidas. La ausencia de un procedimiento uniforme podría facilitar accesos no autorizados y dificultar investigar incidentes. Las preocupaciones por amenazas graves, incluidas las que involucran armas, justifican medidas preventivas; **no se afirma que se haya verificado un incidente específico dentro de la UPBC**.

Otro problema operativo es la demora que puede existir entre el alta institucional y la entrega de la tarjeta física. UniTrack permite entregar una **credencial digital QR tras un registro validado** a estudiantes, docentes y personal, que puede imprimirse y utilizarse en un puesto de acceso autorizado.

**Límite importante:** el QR no detecta armas, no abre ni bloquea puertas por sí solo y no reemplaza a vigilantes, controles perimetrales, acreditación presencial y protocolos de emergencia.

## 2. Objetivo
Fortalecer la seguridad preventiva mediante verificación digital de usuarios autorizados, emisión rápida de credenciales firmadas, historial de entrada/salida, pases temporales a visitantes, avisos institucionales y soporte a usuarios.

## 3. Arquitectura: cliente y servidor
- **Cliente (navegador):** muestra el formulario de registro, tarjeta, camera QR, avisos, reportes e historial. HTML da estructura, CSS apariencia y JavaScript comportamientos como la lectura QR.
- **Servidor (Flask/Python):** recibe solicitudes HTTP, verifica sesión y rol, comprueba firmas y autorizaciones y realiza cambios transaccionales en la base de datos mediante SQLAlchemy.
- **Ejemplo:** `app/static/js/qr-camera.js` interpreta el QR y envía el formulario; rutas Flask y servicios verifican permisos y credencial, registran Entrada o Salida y devuelven el resultado. Una pantalla visible no demuestra por sí sola que la escritura persistió.

## 4. Tecnologías y dónde están realmente usadas

| Tecnología | Uso concreto | Ejemplo del código |
|---|---|---|
| HTML | Estructura de registro, credencial y dashboard | `app/templates/auth_register.html`, `credential_card.html` |
| CSS | Colores, diseño adaptable, menús y tarjetas | Estilos en `app/templates/admin_base.html`, `public_landing.html` |
| JavaScript | Escaneo de cámara, envío del formulario, historial | `app/static/js/qr-camera.js`, `access-history-live.js` |
| Python | Lógica de negocio, seguridad y operaciones | `app/services/account_security_service.py` |
| Flask | Rutas HTTP, sesiones y autorización | `app/routes/auth_routes.py`, `admin_views.py` |
| SQLite | Almacenamiento local | `app/models/user_model.py` y configuración de la app |
| SQLAlchemy | Modelos y transacciones de datos | `app/services/validation_code_service.py` |
| Flask-Login | Sesiones autenticadas y rutas protegidas | `app/routes/admin_views.py`, `credential_views.py` |
| Werkzeug + scrypt | Hash seguro de contraseñas | `app/utils/security.py` |
| itsdangerous + HMAC / hashlib | Firmas y verificación de credenciales | `app/services/permanent_credential_service.py` |
| qrcode y Pillow | Imagen de QR y credencial imprimible | `app/routes/credential_views.py`, `credential_card.html` |
| cryptography + TOTP | Protección de secretos y MFA admin | `app/services/admin_mfa_service.py` |
| Git y GitHub | Versionado de código, no de datos privados | Rama `main` de este repositorio |

Nota: las plantillas dinámicas son un detalle del renderizado web; este inventario se concentra en las tecnologías solicitadas y sus usos específicos.

## 5. Registro de cuentas: sólo con validación administrativa
**Rutas y servicios:** `app/routes/admin_views.py`, `app/routes/auth_routes.py`, `app/services/validation_code_service.py`.

1. Administración verifica personalmente la identidad y pertenencia institucional del solicitante.
2. Un usuario con rol `administrativo` abre `/admin/validation-codes` y genera un código aleatorio de **8 caracteres**, asociado a un **rol** y una **fecha de expiración**.
3. La persona abre `/auth/register-page` y escribe nombre, apellido, usuario, email, teléfono, rol, contraseña y código.
4. Flask rechaza códigos ausentes, inexistentes, usados, revocados, caducados o de otro rol.
5. Tras validación exitosa se crea la cuenta y se consume el código **una sola vez** dentro de la transacción de registro.
6. El usuario inicia sesión y puede ver su tarjeta digital permanente e imprimible en `/credentials/card`.

**Importante:** poseer un código compartido no demuestra por sí mismo afiliación. La comprobación de identidad antes de entregarlo es indispensable para la seguridad.

## 6. Contraseñas, sesiones y protección de cuentas
**Código comprobado:**
- `app/utils/password_policy.py`: mínimo **8 caracteres** (`MIN_PASSWORD_LENGTH = 8`), máximo 1024 y rechazo de claves previsibles o que contengan identificadores. **Quince caracteres no son un mínimo obligatorio.**
- `app/utils/security.py`: `generate_password_hash(password, method="scrypt:32768:8:1")` y comprobación mediante `check_password_hash`.
- `app/services/account_security_service.py`: historial de hashes para impedir reutilizar la contraseña actual o las anteriores **registradas desde la instalación de esta función**.
- En el quinto intento consecutivo incorrecto, la cuenta se bloquea durante **5 minutos**. Se intenta enviar aviso al correo y un enlace de desbloqueo sujeto a confirmación; el transporte HTTPS de Brevo se encuentra desplegado en Render; la recepción y recuperación completa aún requieren verificación. SMTP se conserva para desarrollo local.
- `app/utils/session_security.py`: sesión vinculada al hash actual, invalidando sesiones anteriores al cambiar la contraseña.
- `app/services/admin_mfa_service.py`: segundo factor administrativo TOTP de 30 segundos y códigos de recuperación de un solo uso; hay que inscribir y probar la cuenta.

## 7. Credenciales QR y entradas/salidas
- La credencial permanente es estable entre actualizaciones de vista, está firmada y puede revocarse al aprobar una sustitución: `app/services/permanent_credential_service.py`.
- La cámara decodifica el QR y puede enviar automáticamente el formulario: `app/static/js/qr-camera.js`.
- El escaneo autorizado registra **Entrada** cuando no hay una visita abierta y **Salida** cuando corresponde cerrarla; se conservan eventos históricos por rol.
- Deben probarse por separado: cámara automática, código manual, segunda lectura deliberada, envío duplicado rápido, historial después de recarga y persistencia en la base de datos.
- Un enlace QR abierto pasivamente no equivale a un registro oficial de acceso.

## 8. Visitantes, avisos y soporte
- Visitantes: `app/routes/credential_views.py` y `app/services/visitor_access_service.py`. El administrador puede emitir pase con vigencia definida y revocarlo. Debe verificarse aceptación del pase válido y rechazo del vencido.
- Avisos: solamente administración publica desde `/admin/send-notices` con audiencia `all` o por rol; los destinatarios reciben bandeja y marca de leído. Ejemplos: suspensión de actividades o eventos con fecha y hora. Código: `app/services/university_notice_service.py`.
- Reportes: un usuario autenticado puede enviar error, soporte, consulta o sugerencia desde `/credentials/report`. Administración responde mediante conversación privada del reporte y puede cerrarla. Código: `app/services/support_chat_service.py`. Es mensajería de soporte en la aplicación, **no garantiza respuesta instantánea**.

## 9. Plan de aceptación — evidencias solicitadas una por una
Los **22 casos** se documentan con resultado esperado, observado, fecha y captura. Estado revisado el **21 de noviembre de 2026**: PF-01, PF-02, PF-03, PF-04 y PF-06 tienen **PASS visual** sustentado por capturas previas; **PF-05 tiene PASS de exportación PDF**, verificado con cuatro capturas que muestran la credencial, la opción «Save as PDF», el cuadro de guardado y el PDF abierto en WPS Office. La vista de impresión y el archivo muestran **2 páginas**: incidencia separada de maquetación pendiente de corregir. PF-07 también tiene **PASS visual de rechazo del QR revocado** (21/11/2026, 02:30, mensaje «Escaneo rechazado — This QR was replaced or revoked» tras solicitud y aprobación por administrador). **La ausencia de inserción de eventos debe comprobarse con el control de persistencia PF-14**. PF-08 tiene **PASS visual** de emisión de pase temporal con vigencia de 24 horas; las capturas también muestran **entrada y salida de visitante** aceptadas por el escáner el 21/11/2026. Los otros **14 casos** siguen **Pendientes de evidencia de ejecución**. Se detectó que los eventos de visitantes se guardaban en `visitor_access_logs` pero no aparecían en el historial combinado; el código de GitHub se corrigió para integrar dichos eventos en la tabla y contadores sin migración destructiva. **Confirmado visualmente en el equipo local el 21/11/2026 a las 02:57:** captura de la tabla «Historial de acceso al campus» con visitante «jose», rol «Visitante», origen «Pase de visitante», y entradas y salidas independientes; contadores 12 entradas, 11 salidas y 23 movimientos (incluidos varios escaneos adicionales). Incidencia de historial cerrado tras reiniciar la aplicación actualizada en `C:\\unitrack-new` (commit `9a1b4a7`). Este estado no implica ausencia del código. Las imágenes se integran en el Word académico, con QR oculto para evitar publicar credenciales funcionales; no se suben imágenes identificables al repositorio público.

| Caso | Escenario / evidencia a obtener |
|---|---|
| PF-01 | Página pública visible |
| PF-02 | Dashboard con métricas |
| PF-03 | Salida por QR |
| PF-04 | Historial con movimientos |
| PF-05 | PASS — PDF guardado y abierto (4 capturas del 21/11/2026); incidencia: segunda página en impresión |
| PF-06 | Solicitud QR aprobada |
| PF-07 | PASS visual — QR anterior rechazado tras sustitución aprobada; verificar ausencia de evento en PF-14 |
| PF-08 | PASS visual — pase de visitante emitido con vigencia de 24 h; entrada y salida registradas en escáner |
| PF-09 | Pase caducado rechazado |
| PF-10 | Código alternativo registra movimiento correcto |
| PF-11 | Aviso enviado y recibido por audiencia autorizada |
| PF-12 | Reporte, respuesta y conversación privada |
| PF-13 | Usuario sin privilegios no puede entrar a ruta admin |
| PF-14 | Movimiento permanece después de recarga y en la BD |
| PF-15 | Escaneo duplicado rápido no crea salida accidental |
| PF-16 | Registro sin código / código erróneo / rol distinto rechazado |
| PF-17 | Código válido crea cuenta y no se puede reutilizar |
| PF-18 | Contraseña de 7 rechazada; de 8 válida si cumple política |
| PF-19 | Contraseña ya utilizada rechazada en cambio |
| PF-20 | Cinco intentos erróneos generan bloqueo de 5 minutos |
| PF-21 | Segundo factor admin TOTP probado |
| PF-22 | Cámara detecta automáticamente y registra entrada/salida |

El repositorio contiene `tests/test_unitrack.py` con pruebas automatizadas relevantes para los mecanismos anteriores (registro, QR, bloqueo, MFA, visitantes, chat y avisos). **La presencia de tests en GitHub no prueba su ejecución exitosa en el entorno actual.**

**Privacidad en capturas:** usar cuentas de demostración y no publicar contraseñas, QR activos, códigos de validación, enlaces de desbloqueo ni tokens. Para cada caso, registrar fecha/hora, rol, pasos, resultado esperado y real.

## 10. Próximo paso documentado
**PF-05 COMPLETADO (21/11/2026):** cuatro capturas revisadas y agregadas a la documentación Word. **PF-07 COMPLETADO visualmente (21/11/2026):** solicitud, aprobación, nuevo QR y mensaje de rechazo del anterior. **PF-08 COMPLETADO visualmente (21/11/2026):** formulario administrativo, pase con vigencia y resultados de entrada/salida. **Siguiente paso de corrección:** sincronizar el código del repositorio en el entorno local y verificar que el historial del administrador muestre ambas acciones para el visitante y sume 2 movimientos al total previo. Después continuar con PF-09. Continuar con los restantes casos **de uno en uno**, sin marcar PASS antes de reproducirlos.

---
**Nota de despliegue:** GitHub distribuye código; no sincroniza automáticamente bases SQLite locales, fotografías o secretos entre laptops. Para uso institucional real hacen falta verificación organizacional, operadores, barreras físicas, infraestructura persistente, privacidad y auditorías de seguridad.


### Actualización de permisos temporales (21/11/2026)
El administrador dispone de una selección de duración de pase de visitante de **10, 20, 30, 40 o 50 minutos**, **1 a 24 horas** (incrementos de una hora), **48 o 72 horas**, además de fechas personalizadas. La opción predeterminada es **1 hora**. La vigencia de opciones por duración comienza al crear el pase y es validada en el servidor; valores fuera de la lista se rechazan. Esta modificación facilita ejecutar **PF-09 (caducidad)** con un permiso de 10 minutos, sin esperar 24 horas. **PF-09 queda pendiente de prueba visual con un pase vencido**: el escáner debe impedir una nueva entrada después del vencimiento, aunque admite registrar la salida de alguien que ya estaba dentro.


### Fotografía y credencial visual de visitantes (21/11/2026)
En **Administrador → Credenciales y visitantes**, el formulario de emisión permite adjuntar una fotografía opcional del visitante (JPG, PNG, WEBP o GIF, máximo 5 MB). El archivo se valida y convierte a JPEG sin metadatos; se guarda fuera de la carpeta pública. La credencial temporal imprimible presenta retrato, identidad, motivo de visita, vigencia y QR. El apartado **Pases emitidos** presenta un resumen visual con fotografía, QR, nombre y vigencia, y permite **agregar o cambiar la fotografía de pases anteriores**, sin reemitir o alterar el QR. Las rutas de fotos y QR de previsualización requieren autorización de administrador o propietario de pase vinculado. Se añadió una tabla auxiliar `visitor_pass_photos` creada automáticamente al iniciar la aplicación, conservando las filas antiguas y los registros de acceso. **Prueba automática:** carga y sustitución de retrato, imagen y QR privados, permisos, integridad del archivo y rechazo de contenido falso; conjunto de integración: **82 pruebas correctas** en GitHub Actions. **Pendiente evidencia visual** en el equipo del usuario para el reporte final.


## Actualización de seguridad — 29 de noviembre de 2026

Los roles de las cuentas son inmutables, incluso para administradores. Se eliminó el control de cambio de rol y se bloqueó la ruta correspondiente. Para un cambio de función institucional se desactiva la cuenta anterior y se registra otra con el rol autorizado. Las cuentas con credenciales emitidas o historial protegido no pueden eliminarse mediante el flujo normal. La desactivación es reversible. Verificación local de la rama: 86 pruebas correctas en 39.925 s; CI de la solicitud de cambios aprobado e integración en main completada. [Código de pruebas y resultados](testing/2026-11-29-immutable-roles.md).

CI de la solicitud #3: Linux y Windows, 86 pruebas correctas; auditoría de seguridad aprobada. Integrado en main (`028cc59`). Las pruebas posteriores a la integración aún no se han registrado.


## Integridad transaccional de visitantes — 29 de noviembre de 2026

La aprobación de solicitudes de visitante y la emisión del pase ahora se guardan en una sola transacción; se revierte la operación completa ante errores y se impide la doble aprobación mediante una actualización condicional. Pruebas locales: 3/3 específicas en 2.422 s y 89/89 generales en 39.034 s. I verified the pull request CI: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s (additional pre-merge main recovery runs: 86/86 in 30.454 s and 29.714 s); [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified. No se modificaron registros históricos. [Pruebas y código](testing/2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](testing/2026-11-29-concurrent-access-scans.md).


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](testing/2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](testing/2026-11-30-hosted-secret-mfa.md).


## Actualización del 2 de diciembre de 2026 — interfaz de seguridad administrativa

La versión e4c4806 (PR #20) incorpora una interfaz de autenticación multifactor con fotografía del campus, identidad UniTrack/UPBC y diseño adaptable. Se confirmó visualmente en localhost y Render. Las cuatro tareas de CI finalizaron correctamente; Linux registró 165 pruebas de integración y 70 comprobaciones de diseño Chromium. El cambio no modifica la lógica de autenticación, los formularios ni los permisos. La pantalla de segundo factor es accesible para un administrador que ya inició la primera etapa de autenticación; esto no equivale a acceso al tablero protegido. Queda pendiente la comprobación independiente de acceso anónimo y por roles en producción. [Evidencia y criterios](testing/ADMIN-MFA-BRANDING.md).
