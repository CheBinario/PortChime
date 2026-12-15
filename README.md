# PortChime

A free, local USB connection monitor for Windows, by **CheBinario**.

PortChime helps you investigate repeated USB disconnections while working or gaming. It starts monitoring when opened (configurable), keeps running when minimized to the system tray, and can notify you when the same USB entry disconnects at least three times within 60 seconds. It also displays Windows device problem codes when available.

## Release status

The v1.0.1 maintenance candidate compiled successfully and passed six targeted Windows Sandbox checks (language switching and persistence, startup language, button placement and chart resizing). Controlled scan-gap regression tests and Windows 10 validation are still pending. The unsigned v1.0.1 executable received 4/62 generic detections on VirusTotal on 2026-12-15; the previous v1.0.0 executable received 4/66. These detections remain unresolved. See the [v1.0.1 analysis](https://www.virustotal.com/gui/file/1441bb67ea3aaab7a56877fded2666fab49a84ec604485b639b667ab5c220260). The maintenance candidate is intended for source review; binary distribution is not recommended while the detections remain unresolved. Do not disable security protections.

**Estado de publicación:** v1.0.1 compilada y con seis comprobaciones específicas aprobadas en Windows Sandbox (idioma, persistencia, botón y gráfico). Faltan pruebas controladas de regresión de errores de lectura y validación en Windows 10. El ejecutable sin firma v1.0.1 recibió 4/62 detecciones genéricas en VirusTotal el 15/12/2026; v1.0.0 recibió 4/66. Las detecciones siguen sin resolver. Se recomienda revisar el código fuente y no distribuir el binario hasta aclararlas. No desactives las protecciones.

## Download and usage

Download the portable `PortChime.exe` and its SHA-256 checksum from this repository's Releases page, if a tested binary has been published. No installer or administrator privileges are required. The first release targets Windows 10/11 x64 with .NET Framework 4.8; testing on Windows 10 is still pending. The binary is unsigned unless explicitly stated in a release. Windows may warn about an unfamiliar application. Do not disable Windows security protections.

Open the executable. The monitor is active by default. Minimize it to the notification area; double-click its icon to restore it. Closing the window or selecting Exit completely ends monitoring. Settings lets you disable automatic monitoring, enable sound, or hide device names. A dedicated Español/English button changes the interface immediately and saves the language preference. New installations default to English; existing saved language preferences are preserved. Restoring settings defaults does not change the language. Saving a changed automatic-monitoring preference starts or stops the monitor immediately. Stopping preserves session results; starting another session clears them after confirmation if events exist.

## Features and limits

- USB entries and timestamps, a 60-second activity graph and up to 300 visible events.
- Repeated-disconnection alerts; Windows can suppress notifications.
- Windows-reported device problem codes (when available), not a hardware repair or definitive diagnosis.
- Private text reports and comparison of two comparable sessions of at least 60 seconds each.
- One physical peripheral may have multiple USB entries. Power-only devices and very short events may not be detected. Intentional disconnections count. A lack of events does not prove stability. No automatic repairs or startup with Windows.

## Privacy

Device names and instance identifiers are processed locally in memory. Names are visible by default and can be hidden. Notifications use session aliases. Reports omit real names, instance IDs, serial numbers and absolute timestamps; review a report before sharing. Only six boolean preferences are stored at `%LOCALAPPDATA%\CheBinario\PortChime\preferences-v1.txt`. Session data is discarded when exiting. No telemetry, automatic uploads or network features are implemented. No service or driver is installed.

## Build from source

On Windows x64, use the included `Build.ps1` in a normal, non-elevated Windows PowerShell 5.1 session. Read the script before running it; it embeds the reviewed source and resources and checks their hashes. It uses the local Microsoft .NET Framework compiler, creates a separate lab directory, requests a Defender scan and creates a restricted Windows Sandbox configuration. It does not automatically run the executable. Defender and firewall checks are requirements of this build script, not of PortChime itself. Check the actual scan result before running. Build output includes the binary SHA-256; rebuilds are not claimed to be byte-identical. To develop changes, edit `Program.cs` and update the embedded source and expected hash in `Build.ps1` before rebuilding. Windows Sandbox is optional for end users but recommended for testing.

---

# Español

Monitor USB gratuito y local para Windows. Ayuda a investigar desconexiones repetidas de periféricos. Abre con el monitoreo activo por defecto; podés deshabilitarlo en Configuración, minimizar junto al reloj o salir completamente. El cambio del monitoreo automático se aplica al guardar. No inicia con Windows. El botón Español/English cambia el idioma al instante y guarda la preferencia. Las instalaciones nuevas abren en inglés; se conserva el idioma elegido anteriormente. Restablecer los ajustes no modifica el idioma.

**Uso:** descargá `PortChime.exe` y su SHA-256 desde Releases cuando exista una compilación probada. No requiere instalación ni permisos de administrador. El ejecutable inicial no tiene firma digital. No desactives las protecciones de Windows. Windows 10/11 x64 con .NET Framework 4.8; Windows 10 aún no probado.

Detecta entradas USB, registra conexiones y desconexiones, muestra actividad de los últimos 60 segundos, avisa al registrar tres desconexiones de una misma entrada en esa ventana y muestra códigos de problema informados por Windows si están disponibles. Permite exportar un informe anonimizado y comparar dos sesiones. Puede haber varias entradas por dispositivo físico, eventos breves perdidos y conexiones exclusivamente eléctricas invisibles para Windows. No confirma ni repara fallas de hardware. Las notificaciones pueden ser silenciadas por Windows.

**Privacidad:** sin telemetría ni envíos automáticos. Los nombres e identificadores se procesan en memoria; los nombres pueden ocultarse. Los informes y notificaciones utilizan alias; revisá el informe antes de compartirlo. Solo se guardan seis opciones booleanas en el archivo indicado arriba. Al salir se pierde la sesión. Para compilar, seguí las instrucciones de Build from source; el script no ejecuta la aplicación automáticamente.

## About the project 🇦🇷

PortChime is an independent project created out of passion for technology and a desire to contribute something useful to the community.

Free, open source, and available for anyone to study, modify or improve under the MIT License.

Suggestions, contributions and bug reports are welcome. If you find this project useful, consider leaving a star ⭐.

## Sobre el proyecto

PortChime es un proyecto independiente creado por amor a la tecnología y con ganas de aportar algo útil a la comunidad.

Gratuito, de código abierto y disponible para que cualquiera pueda estudiarlo, modificarlo o mejorarlo bajo la licencia MIT.

Toda sugerencia, contribución o reporte de errores es bienvenido.

Hecho en Argentina.

— CheBinario
