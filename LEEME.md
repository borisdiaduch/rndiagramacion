# Tablero de #diagramación — Diario RÍO NEGRO

Tablero con los pedidos al equipo de diagramación por día, tipo, estado y hora. Se publica con GitHub Pages
desde `main` y no aparece en buscadores (noindex). La página es pública, pero **los recuentos solo se
publican cifrados**: la página pide usuario y contraseña y los descifra en el navegador (mismo esquema que
el tablero Marfeel de `rninteractivo`).

## Cómo se actualiza

1. La tarea programada de Claude arma el resumen del día anterior, se lo manda a Boris por Slack y arma el
   JSON del día (solo recuentos).
2. Sella ese JSON con la clave pública del tablero: `python3 actualizar.py --sellar '<json>'` (imprime una
   línea de texto cifrado; necesita `pip install pynacl`).
3. Dispara el workflow **«Tablero Diagramación»** por la API pasándole esa línea como `dia`. No hace commits.
4. El workflow abre el historial cifrado, suma el día, lo vuelve a cifrar para los usuarios de
   `DIAG_USUARIOS` y reemplaza el único commit de la rama **`diagramacion-datos`** (`datos.json` +
   `clave-publica.txt`). La página baja `datos.json` de esa rama.

En `main` no hay recuentos: no hay `data.json` y `index.html` solo apunta a la rama de datos.
`actualizar.py --agregar` (el flujo viejo) quedó desactivado y no escribe nada.

## Secretos (Settings → Secrets and variables → Actions → New repository secret)

- `DIAG_CLAVE_PRIVADA`: 32 bytes al azar en base64. Se genera con `openssl rand -base64 32`.
  Abre el historial y los días sellados. Si se pierde o se cambia, el historial cifrado ya no se puede abrir:
  guardá una copia en un gestor de contraseñas.
- `DIAG_USUARIOS`: quiénes pueden ver el tablero, una línea `usuario:contraseña` por persona (contraseñas de
  12 caracteres o más). Las líneas vacías y las que empiezan con `#` se ignoran.

Si falta alguno, el workflow falla y no publica nada.

## Sumar o quitar usuarios

Editar `DIAG_USUARIOS` y correr el workflow a mano (Actions → «Tablero Diagramación» → «Run workflow»,
con todo vacío). Cada corrida cifra con una clave nueva: quien se quitó deja de poder abrir los datos desde
esa corrida (aunque tuviera «Recordarme» activado).

## Primera vez

1. Con los dos secretos cargados, correr el workflow a mano con `historial_nuevo` tildado: crea la rama
   `diagramacion-datos` con un historial vacío y publica `clave-publica.txt`.
2. Importar el historial anterior sin pasarlo nunca en claro por el repo: `python3 actualizar.py
   --sellar-archivo historial.json` (un archivo `{"dias": [...]}`) y correr el workflow con esa línea en `dia`.

## Carga a mano de un día

Si la tarea avisa que el tablero no se actualizó, el JSON del día se sella con `python3 actualizar.py --sellar
'<json>'` y se pega la línea resultante en `dia` al correr el workflow a mano. Nunca pegues el JSON en claro.
