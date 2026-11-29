# Shell de Windows (Fase 0, paso 1)

Contenedor mínimo de WebView2 descrito en las secciones 5.1 y 6.4 del documento técnico. No contiene lógica de negocio.

## Qué hace hoy

- Ventana única con WebView2 (por defecto abre `shell/web-test`, una página de prueba).
- Instancia única: una segunda copia solo trae la primera al frente.
- Icono en bandeja (Abrir / Salir). Cerrar la ventana la oculta; con una llamada en curso la minimiza, y salir pide confirmación.
- Permisos: solo el micrófono y solo para los orígenes permitidos. Navegación fuera de ellos y ventanas emergentes: bloqueadas.
- Parámetros de estabilidad (configurables) para que el motor no limite temporizadores ni audio con la ventana oculta o tapada.
- Aviso de la página al shell: `{"type":"call.state","inCall":true|false}`. En llamada, el nivel de memoria es siempre normal; con la ventana oculta y sin llamada baja a «Low». El motor nunca se suspende.
- Registro de errores en `%LOCALAPPDATA%\CallCenter\logs` (7 días).

## Lo que aún no hace (sección 5.1)

Atajos globales, arranque automático opcional, actualizaciones y reinicio del motor si su proceso principal muere (hoy solo avisa).

## Requisitos

Windows 11, SDK de .NET 8 y el runtime de WebView2 (Evergreen).

## Compilar y ejecutar

```
cd shell
dotnet run
```

Publicar: `dotnet publish -c Release -r win-x64 --self-contained false` (el equipo necesita el runtime de escritorio de .NET 8; decidir si se empaqueta aparte).

## Qué comprobar con la página de prueba

1. El puente aparece «disponible» y, al pulsar los botones de llamada, el log registra el cambio de estado.
2. «Probar micrófono» funciona sin ventana de permiso. Si falla en este origen, avísame: habría que ajustar cómo se sirve la página.
3. Minimiza o tapa la ventana 30 minutos: la deriva máxima del temporizador debe seguir baja (sección 6.5).
4. Cierra la ventana, abre una segunda copia y sal desde la bandeja.

## Medir recursos (sección 6.5)

Con el shell abierto:

```
powershell -File tools\measure-memory.ps1 -DurationMinutes 60 -IntervalSeconds 10 -Out memoria.csv
```

Suma el shell y todos sus procesos de WebView2 y guarda memoria (working set y privada) y CPU. El criterio de la sección 6.5 es ≤ ~250 MB.

## Estado de la verificación

Escrito sin poder compilarlo con el SDK real. Solo comprobé que el código C# no tiene errores de sintaxis. Falta compilarlo y probarlo en Windows 11, y confirmar que la versión del paquete `Microsoft.Web.WebView2` existe en NuGet (cambia el número en el `.csproj` si no).
