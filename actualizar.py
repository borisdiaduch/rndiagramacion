#!/usr/bin/env python3
"""Tablero de #diagramación: los recuentos solo se publican cifrados.

En main no hay recuentos. El historial vive cifrado en la rama «diagramacion-datos» (datos.json)
y lo arma GitHub Actions («Tablero Diagramación», .github/workflows/tablero-diagramacion.yml).
La página baja ese archivo y lo descifra en el navegador con usuario y contraseña (como el tablero Marfeel).

Usos:
  python3 actualizar.py --sellar '<json del día>' [--clave-publica ARCHIVO]
  python3 actualizar.py --sellar-archivo historial.json [--clave-publica ARCHIVO]
      Valida y cifra con la clave pública del tablero (sobre sellado de libsodium) un día, o un historial
      completo {"dias": [...]} para importarlo. Imprime una sola línea de texto cifrado para pasar como «dia»
      al workflow. No escribe archivos. La clave pública sale, si no se indica otra, de clave-publica.txt en
      la rama diagramacion-datos. Necesita PyNaCl: pip install pynacl

  python3 actualizar.py --publicar --salida DIR [--previo ARCHIVO]
      Lo corre el workflow. Abre el historial cifrado anterior, le suma lo que llegó sellado (variable DIA:
      un día o varios), lo vuelve a cifrar para los usuarios de DIAG_USUARIOS y deja en DIR datos.json y
      clave-publica.txt. Variables: DIAG_USUARIOS, DIAG_CLAVE_PRIVADA (secretos), DIA, HISTORIAL_NUEVO.
      Si falta un secreto o algo no cierra, termina con error sin escribir nada.

El JSON de un día lleva estas claves (todas obligatorias salvo franja_pico*/por_hora):
  fecha (AAAA-MM-DD), pedidos, diagramacion, ajustes, otros, completados,
  sin_azul, abiertos, reiterados_casos, ajustes_extra, franja_pico (hora 0-23 o null),
  franja_pico_n (o null), por_hora ({"14": 5, "15": 4, ...}: pedidos por hora de inicio;
  la suma tiene que dar 'pedidos')
Un día sin pedidos se carga con todo en 0 y franja_pico null.
"""
import base64, datetime, hashlib, json, os, pathlib, re, secrets, subprocess, sys

AQUI = pathlib.Path(__file__).resolve().parent
RAMA_DATOS = "diagramacion-datos"
NUM = ["pedidos", "diagramacion", "ajustes", "otros", "completados", "sin_azul",
       "abiertos", "reiterados_casos", "ajustes_extra"]
CLAVES_DIA = set(NUM) | {"fecha", "franja_pico", "franja_pico_n", "por_hora"}
ITERACIONES = 600_000          # PBKDF2-SHA256, igual que el tablero Marfeel
PREFIJO = "rndiagramacion"     # separa los ids y sales de los de otros tableros
CAMPOS_SOBRE = {"cifrado", "v", "iter", "usuarios", "servicio", "iv", "ct"}


class Falla(Exception):
    pass


def b64(b):
    return base64.b64encode(b).decode()


def deb64(t):
    return base64.b64decode(t, validate=True)


def validar(d):
    if not isinstance(d, dict):
        raise Falla("cada día tiene que ser un objeto JSON")
    otras = set(d) - CLAVES_DIA
    if otras:  # sin nombres ni textos: solo recuentos
        raise Falla(f"{d.get('fecha')}: claves no permitidas: {', '.join(sorted(otras))}")
    try:
        datetime.date.fromisoformat(d["fecha"])
    except Exception:
        raise Falla("'fecha' tiene que ser AAAA-MM-DD")
    for k in NUM:
        if not isinstance(d.get(k), int) or isinstance(d.get(k), bool) or d[k] < 0:
            raise Falla(f"{d['fecha']}: '{k}' tiene que ser un entero >= 0")
    if d["diagramacion"] + d["ajustes"] + d["otros"] != d["pedidos"]:
        raise Falla(f"{d['fecha']}: diagramacion + ajustes + otros != pedidos")
    if d["completados"] > d["pedidos"] or d["sin_azul"] > d["completados"]:
        raise Falla(f"{d['fecha']}: completados/sin_azul fuera de rango")
    if d["completados"] + d["abiertos"] != d["pedidos"]:
        raise Falla(f"{d['fecha']}: completados + abiertos != pedidos")
    d.setdefault("franja_pico", None)
    d.setdefault("franja_pico_n", None)
    if "por_hora" in d:
        ph = d["por_hora"]
        try:
            ok = isinstance(ph, dict) and all(0 <= int(h) <= 23 and isinstance(n, int) and n >= 0 for h, n in ph.items())
        except ValueError:
            ok = False
        if not ok:
            raise Falla(f"{d['fecha']}: 'por_hora' tiene que ser {{\"hora\": cantidad}} con horas 0-23")
        if sum(ph.values()) != d["pedidos"]:
            raise Falla(f"{d['fecha']}: la suma de por_hora no da el total de pedidos")
        d["por_hora"] = {str(int(h)): n for h, n in sorted(ph.items(), key=lambda kv: int(kv[0])) if n}
    return d


# ---------- claves ----------

def nacl():
    try:
        from nacl.public import PrivateKey, PublicKey, SealedBox
    except ImportError:
        raise Falla("falta PyNaCl: pip install pynacl")
    return PrivateKey, PublicKey, SealedBox


def clave_privada(texto):
    PrivateKey, _, _ = nacl()
    if not (texto or "").strip():
        raise Falla("falta el secreto DIAG_CLAVE_PRIVADA (32 bytes al azar en base64: openssl rand -base64 32)")
    try:
        crudo = deb64(texto.strip())
    except Exception:
        crudo = b""
    if len(crudo) != 32:
        raise Falla("DIAG_CLAVE_PRIVADA no es válida: tienen que ser 32 bytes en base64 (openssl rand -base64 32)")
    return PrivateKey(crudo)


def clave_publica(texto):
    _, PublicKey, _ = nacl()
    try:
        crudo = deb64(texto.strip())
    except Exception:
        crudo = b""
    if len(crudo) != 32:
        raise Falla("la clave pública no es válida (32 bytes en base64)")
    return PublicKey(crudo)


def leer_usuarios(texto):
    """Una línea «usuario:contraseña» por persona. Se ignoran líneas vacías y las que empiezan con #.
    Los errores nunca muestran usuarios ni contraseñas (el registro de Actions es público)."""
    out, vistos = [], set()
    for i, linea in enumerate((texto or "").splitlines(), 1):
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        if ":" not in linea:
            raise Falla(f"DIAG_USUARIOS, línea {i}: falta el «:» entre usuario y contraseña")
        u, c = (x.strip() for x in linea.split(":", 1))
        if not u or not c:
            raise Falla(f"DIAG_USUARIOS, línea {i}: usuario o contraseña vacíos")
        if len(c) < 12:
            raise Falla(f"DIAG_USUARIOS, línea {i}: la contraseña tiene que tener 12 caracteres o más")
        if u.lower() in vistos:
            raise Falla(f"DIAG_USUARIOS, línea {i}: usuario repetido")
        vistos.add(u.lower())
        out.append((u, c))
    if not out:
        raise Falla("falta el secreto DIAG_USUARIOS (una línea usuario:contraseña por persona)")
    return out


# ---------- sobre cifrado (mismo esquema que el tablero Marfeel) ----------

def id_usuario(u):
    return hashlib.sha256((PREFIJO + ":" + u.strip().lower()).encode("utf-8")).hexdigest()


def kek_usuario(uid, clave, iteraciones):
    sal = hashlib.sha256((PREFIJO + "-sal:" + uid).encode("utf-8")).digest()[:16]
    return hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), sal, iteraciones, 32)


def cifrar(datos, usuarios, publica):
    """AES-GCM con una clave al azar. Esa clave se guarda una vez por usuario (cifrada con PBKDF2 de su
    contraseña, como en Marfeel) y una vez más en un sobre sellado para la clave del workflow («servicio»),
    para que Actions pueda sumar días aunque cambien los usuarios."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, _, SealedBox = nacl()
    clave, iv = AESGCM.generate_key(bit_length=256), secrets.token_bytes(12)
    texto = json.dumps(datos, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    entradas = []
    for u, c in usuarios:
        uid = id_usuario(u)
        ivu = secrets.token_bytes(12)
        entradas.append({"id": uid, "iv": b64(ivu),
                         "k": b64(AESGCM(kek_usuario(uid, c, ITERACIONES)).encrypt(ivu, clave, uid.encode("utf-8")))})
    secrets.SystemRandom().shuffle(entradas)  # el orden no delata el orden del secreto
    return {"cifrado": True, "v": 1, "iter": ITERACIONES, "usuarios": entradas,
            "servicio": b64(SealedBox(publica).encrypt(clave)),
            "iv": b64(iv), "ct": b64(AESGCM(clave).encrypt(iv, texto, None))}


def abrir_servicio(C, privada):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, _, SealedBox = nacl()
    try:
        clave = SealedBox(privada).decrypt(deb64(C["servicio"]))
        return json.loads(AESGCM(clave).decrypt(deb64(C["iv"]), deb64(C["ct"]), None))
    except Exception:
        raise Falla("no se pudo abrir el historial con DIAG_CLAVE_PRIVADA (¿cambió la clave?). No se publicó nada.")


def abrir_usuario(C, usuario, clave):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    uid = id_usuario(usuario)
    e = next((x for x in C["usuarios"] if x["id"] == uid), None)
    if not e:
        return None
    k = AESGCM(kek_usuario(uid, clave, C["iter"])).decrypt(deb64(e["iv"]), deb64(e["k"]), uid.encode("utf-8"))
    return json.loads(AESGCM(k).decrypt(deb64(C["iv"]), deb64(C["ct"]), None))


def dias_de(contenido):
    """Un día suelto o un historial {"dias": [...]} (solo esas claves): devuelve la lista de días validados."""
    if isinstance(contenido, dict) and "dias" in contenido:
        if set(contenido) - {"dias", "actualizado"} or not isinstance(contenido["dias"], list) or not contenido["dias"]:
            raise Falla("el historial tiene que ser {\"dias\": [ ... ]} con al menos un día")
        dias = [validar(d) for d in contenido["dias"]]
    else:
        dias = [validar(contenido)]
    if len({d["fecha"] for d in dias}) != len(dias):
        raise Falla("hay fechas repetidas")
    return dias


def sellar(contenido, publica):
    _, _, SealedBox = nacl()
    return b64(SealedBox(publica).encrypt(json.dumps(contenido, ensure_ascii=False, separators=(",", ":")).encode("utf-8")))


def abrir_dia(texto, privada):
    _, _, SealedBox = nacl()
    try:
        contenido = json.loads(SealedBox(privada).decrypt(deb64(re.sub(r"\s+", "", texto))))
    except Exception:
        raise Falla("lo recibido no se pudo abrir: tiene que ser la salida de «actualizar.py --sellar» "
                    "con la clave pública actual")
    return dias_de(contenido)


# ---------- comandos ----------

def git(*args):
    return subprocess.run(["git", *args], cwd=AQUI, capture_output=True, text=True)


def cmd_sellar(argv):
    archivo = "--sellar-archivo" in argv
    i = argv.index("--sellar-archivo" if archivo else "--sellar")
    if i + 1 >= len(argv):
        raise Falla("uso: actualizar.py --sellar '<json del día>'  ó  --sellar-archivo historial.json")
    try:
        texto_json = pathlib.Path(argv[i + 1]).read_text(encoding="utf-8") if archivo else argv[i + 1]
        contenido = json.loads(texto_json)
    except (OSError, json.JSONDecodeError) as e:
        raise Falla(f"el JSON no es válido: {e}")
    dias = dias_de(contenido)
    contenido = dias[0] if len(dias) == 1 and "dias" not in contenido else {"dias": dias}
    if "--clave-publica" in argv:
        texto = pathlib.Path(argv[argv.index("--clave-publica") + 1]).read_text(encoding="utf-8")
    else:
        r = git("fetch", "-q", "--depth=1", "origin", RAMA_DATOS)
        if r.returncode:
            raise Falla(f"no pude traer la rama {RAMA_DATOS} para leer la clave pública: {r.stderr.strip()}")
        r = git("show", "FETCH_HEAD:clave-publica.txt")
        if r.returncode:
            raise Falla(f"la rama {RAMA_DATOS} no tiene clave-publica.txt")
        texto = r.stdout
    sellado = sellar(contenido, clave_publica(texto))
    if len(sellado) > 60000:  # límite de GitHub para las entradas de workflow_dispatch (65.535 caracteres)
        raise Falla(f"el texto sellado tiene {len(sellado)} caracteres: es demasiado para una sola corrida; partilo en tandas")
    print(sellado)


def cmd_publicar(argv):
    if "--salida" not in argv:
        raise Falla("uso: actualizar.py --publicar --salida DIR [--previo ARCHIVO]")
    salida = pathlib.Path(argv[argv.index("--salida") + 1])
    previo = pathlib.Path(argv[argv.index("--previo") + 1]) if "--previo" in argv else None

    # 1) secretos: sin ellos no se escribe nada
    privada = clave_privada(os.environ.get("DIAG_CLAVE_PRIVADA"))
    usuarios = leer_usuarios(os.environ.get("DIAG_USUARIOS"))
    publica = privada.public_key

    # 2) historial anterior
    hay_previo = bool(previo and previo.exists() and previo.stat().st_size)
    if hay_previo:
        C = json.loads(previo.read_text(encoding="utf-8"))
        if C.get("cifrado") is not True:
            raise Falla("el historial anterior no está cifrado: no se usa ni se publica")
        datos = abrir_servicio(C, privada)
        origen = "historial cifrado anterior"
    elif (os.environ.get("HISTORIAL_NUEVO") or "").lower() == "true":
        datos = {"actualizado": None, "dias": []}
        origen = "historial vacío"
    else:
        raise Falla(f"no hay historial en {RAMA_DATOS}. La primera vez corré el workflow con «historial_nuevo» "
                    "y después importá el historial sellado como «dia».")
    dias = {}
    for d in datos.get("dias", []):
        d = validar(d)
        dias[d["fecha"]] = d

    # 3) lo que llegó sellado: un día o un historial para importar (reemplaza las fechas que ya estuvieran)
    texto_dia = (os.environ.get("DIA") or "").strip()
    nuevos = abrir_dia(texto_dia, privada) if texto_dia else []
    for d in nuevos:
        dias[d["fecha"]] = d

    from zoneinfo import ZoneInfo
    nuevo = {"actualizado": datetime.datetime.now(ZoneInfo("America/Argentina/Buenos_Aires")).strftime("%Y-%m-%d %H:%M"),
             "dias": [dias[f] for f in sorted(dias)]}

    # 4) cifrar y comprobar antes de escribir
    C = cifrar(nuevo, usuarios, publica)
    texto = json.dumps(C, separators=(",", ":"))
    if set(C) != CAMPOS_SOBRE or '"fecha"' in texto or '"pedidos"' in texto:
        raise Falla("el resultado no es un sobre cifrado: no se publica")
    if abrir_servicio(C, privada) != nuevo or abrir_usuario(C, *usuarios[0]) != nuevo:
        raise Falla("la verificación del cifrado falló: no se publica")

    salida.mkdir(parents=True, exist_ok=True)
    (salida / "datos.json").write_text(texto, encoding="utf-8")
    (salida / "clave-publica.txt").write_text(b64(bytes(publica)) + "\n", encoding="utf-8")
    # sin recuentos en el registro (es público): solo cuántos días hay y para cuántos usuarios
    ultimo = nuevo["dias"][-1]["fecha"] if nuevo["dias"] else "ninguno"
    print(f"Listo: {len(nuevo['dias'])} días (último {ultimo}), desde {origen}"
          f"{f', más {len(nuevos)} día(s) recibido(s) sellado(s)' if nuevos else ''}; cifrado para {len(usuarios)} usuarios.")


def main():
    argv = sys.argv[1:]
    try:
        if "--sellar" in argv or "--sellar-archivo" in argv:
            cmd_sellar(argv)
        elif "--publicar" in argv:
            cmd_publicar(argv)
        elif "--agregar" in argv:
            # la tarea vieja: nunca más se guardan recuentos en claro en el repo
            raise Falla("--agregar quedó desactivado: el tablero ya no guarda recuentos en claro (data.json/index.html). "
                        "Usá «actualizar.py --sellar» y el workflow «Tablero Diagramación» (ver LEEME.md). "
                        "No se modificó ningún archivo.")
        else:
            print(__doc__)
            return 2
    except Falla as e:
        prefijo = "::error::" if os.environ.get("GITHUB_ACTIONS") else "ERROR: "
        print(prefijo + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
