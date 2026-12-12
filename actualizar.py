#!/usr/bin/env python3
"""Actualiza el tablero de #diagramación.

Uso:
  python3 diagramacion/actualizar.py                      # solo reinyecta data.json en index.html
  python3 diagramacion/actualizar.py --agregar '<json>'   # agrega o reemplaza un día y reinyecta

El JSON de un día lleva estas claves (todas obligatorias salvo franja_pico*):
  fecha (AAAA-MM-DD), pedidos, diagramacion, ajustes, otros, completados,
  sin_azul, abiertos, reiterados_casos, ajustes_extra, franja_pico (hora 0-23 o null),
  franja_pico_n (o null), por_hora ({"14": 5, "15": 4, ...}: pedidos por hora de inicio;
  la suma tiene que dar 'pedidos'; opcional pero recomendado)
Un día sin pedidos se carga con todo en 0 y franja_pico null.
"""
import json, re, sys, datetime, pathlib

AQUI = pathlib.Path(__file__).resolve().parent
DATA = AQUI / "data.json"
HTML = AQUI / "index.html"
NUM = ["pedidos", "diagramacion", "ajustes", "otros", "completados", "sin_azul",
       "abiertos", "reiterados_casos", "ajustes_extra"]


def validar(d):
    datetime.date.fromisoformat(d["fecha"])
    for k in NUM:
        if not isinstance(d.get(k), int) or d[k] < 0:
            raise ValueError(f"{d['fecha']}: '{k}' tiene que ser un entero >= 0")
    if d["diagramacion"] + d["ajustes"] + d["otros"] != d["pedidos"]:
        raise ValueError(f"{d['fecha']}: diagramacion + ajustes + otros != pedidos")
    if d["completados"] > d["pedidos"] or d["sin_azul"] > d["completados"]:
        raise ValueError(f"{d['fecha']}: completados/sin_azul fuera de rango")
    if d["completados"] + d["abiertos"] != d["pedidos"]:
        raise ValueError(f"{d['fecha']}: completados + abiertos != pedidos")
    d.setdefault("franja_pico", None)
    d.setdefault("franja_pico_n", None)
    if "por_hora" in d:
        ph = d["por_hora"]
        if not isinstance(ph, dict) or any(not (0 <= int(h) <= 23) or not isinstance(n, int) or n < 0 for h, n in ph.items()):
            raise ValueError(f"{d['fecha']}: 'por_hora' tiene que ser {{\"hora\": cantidad}} con horas 0-23")
        if sum(ph.values()) != d["pedidos"]:
            raise ValueError(f"{d['fecha']}: la suma de por_hora no da el total de pedidos")
        d["por_hora"] = {str(int(h)): n for h, n in sorted(ph.items(), key=lambda kv: int(kv[0])) if n}
    return d


def main():
    datos = json.loads(DATA.read_text(encoding="utf-8"))
    if len(sys.argv) >= 3 and sys.argv[1] == "--agregar":
        nuevo = validar(json.loads(sys.argv[2]))
        datos["dias"] = [d for d in datos["dias"] if d["fecha"] != nuevo["fecha"]] + [nuevo]
    for d in datos["dias"]:
        validar(d)
    datos["dias"].sort(key=lambda d: d["fecha"])
    from zoneinfo import ZoneInfo
    datos["actualizado"] = datetime.datetime.now(ZoneInfo("America/Argentina/Buenos_Aires")).strftime("%Y-%m-%d %H:%M")

    lineas = ",\n    ".join(json.dumps(d, ensure_ascii=False) for d in datos["dias"])
    texto = '{\n  "actualizado": "%s",\n  "dias": [\n    %s\n  ]\n}\n' % (datos["actualizado"], lineas)
    DATA.write_text(texto, encoding="utf-8")

    html = HTML.read_text(encoding="utf-8")
    bloque = '<script id="datos" type="application/json">\n' + texto + "</script>"
    html, n = re.subn(r'<script id="datos" type="application/json">.*?</script>', lambda m: bloque,
                      html, flags=re.S)
    if n != 1:
        raise SystemExit("No encontré el bloque <script id=\"datos\"> en index.html")
    HTML.write_text(html, encoding="utf-8")
    print(f"OK: {len(datos['dias'])} días, último {datos['dias'][-1]['fecha']}")


if __name__ == "__main__":
    main()
