#!/usr/bin/env bash
# Sube datos.json (cifrado) y clave-publica.txt de la carpeta $1 a la rama «diagramacion-datos»,
# reemplazando su único commit (así el repo no acumula versiones). Lo usa el workflow «Tablero Diagramación».
set -euo pipefail
SALIDA="$(cd "$1" && pwd)"
[ -s "$SALIDA/datos.json" ] && [ -s "$SALIDA/clave-publica.txt" ] || { echo "::error::No hay datos cifrados para publicar."; exit 1; }
# última barrera: solo sube un sobre cifrado, nunca recuentos en claro
python3 - "$SALIDA/datos.json" <<'PY'
import json, sys
C = json.load(open(sys.argv[1], encoding="utf-8"))
if C.get("cifrado") is not True or set(C) != {"cifrado", "v", "iter", "usuarios", "servicio", "iv", "ct"}:
    sys.exit("::error::datos.json no es un sobre cifrado: no se publica.")
PY
REMOTO="${DATOS_REMOTO:-https://x-access-token:${TOKEN}@github.com/${GITHUB_REPOSITORY}}"
TMP="$(mktemp -d)"; cd "$TMP"
git init -q -b diagramacion-datos
cp "$SALIDA/datos.json" "$SALIDA/clave-publica.txt" .
git add datos.json clave-publica.txt
git -c user.name="github-actions[bot]" -c user.email="41898699+github-actions[bot]@users.noreply.github.com" \
  commit -q -m "Datos cifrados del tablero de Diagramación ($(date '+%d/%m %H:%M'))"
git push -q -f "$REMOTO" HEAD:diagramacion-datos
echo "Publicado en la rama diagramacion-datos."
