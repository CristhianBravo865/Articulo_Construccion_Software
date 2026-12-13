"""Utilidades compartidas: prompt de PatchLM, extraccion de codigo y Bandit."""
import ast
import json
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]


def leer_csv_manual(ruta):
    """CSV editado a mano: Excel en espanol puede guardarlo con ';' y en cp1252."""
    import csv
    datos = Path(ruta).read_bytes()
    try:
        texto = datos.decode("utf-8-sig")
    except UnicodeDecodeError:
        texto = datos.decode("cp1252")
    lineas = texto.splitlines()
    sep = ";" if lineas[0].count(";") > lineas[0].count(",") else ","
    return list(csv.DictReader(lineas, delimiter=sep))


def respuesta_manual(v):
    return (v or "").strip().lower().replace("í", "i")


def cargar_config():
    import yaml
    return yaml.safe_load((RAIZ / "config.yaml").read_text(encoding="utf-8"))


# Prompt de evaluacion copiado de PatchLM (source/prompt.py, generate_eval_prompt_codellama).
# Se respeta el texto original, incluida la frase "its vulnerable".
PROMPT_PATCHLM = (
    "You are a powerful code-fixing model.\n"
    "Your job is to analyze and fix vulnerabilities in code.\n"
    "You are given a snippet of vulnerable code and its vulnerable.\n"
    "You must output the fixed version of the code snippet.\n\n"
    "### Input:\n{question}\n\n"
    "### vulnerable:\n{vulnerable}\n\n"
    "### Response:\n"
)
PREGUNTA = "What is the fix version of the code for the following vulnerability?"


def construir_prompt(codigo_vulnerable: str) -> str:
    return PROMPT_PATCHLM.format(question=PREGUNTA, vulnerable=codigo_vulnerable)


def construir_entrada(tok, codigo_vulnerable: str, plantilla: str = "cruda"):
    """Tokeniza el prompt de PatchLM.

    cruda: el texto tal cual (como en PatchLM, cuyo modelo ajustado aprendio ese formato).
    chat:  el mismo texto como mensaje de usuario dentro de la plantilla de chat del modelo
           (para CodeLlama-Instruct: <s>[INST] ... [/INST]); se quita la marca "### Response:",
           porque la plantilla ya indica donde empieza la respuesta.
    """
    texto = construir_prompt(codigo_vulnerable)
    if plantilla == "cruda":
        return tok(texto, return_tensors="pt")
    if plantilla == "chat":
        texto = texto.rsplit("### Response:", 1)[0].rstrip() + "\n"
        return tok.apply_chat_template([{"role": "user", "content": texto}],
                                       add_generation_prompt=True, return_tensors="pt",
                                       return_dict=True)
    raise ValueError(f"plantilla desconocida: {plantilla}")


def _recortar_prosa_i(bloque: str) -> tuple[str, int] | None:
    """Quita lineas iniciales de prosa hasta que el resto sea Python con al menos una
    sentencia (un bloque con solo comentarios no cuenta). Devuelve (codigo, lineas quitadas)."""
    lineas = bloque.strip("\n").splitlines()
    for i in range(min(len(lineas), 6)):
        resto = "\n".join(lineas[i:]).strip("\n")
        if not resto.strip():
            continue
        try:
            if ast.parse(normalizar(resto)).body:
                return resto, i
        except (SyntaxError, ValueError):
            pass
    return None


def _recortar_prosa(bloque: str) -> str | None:
    r = _recortar_prosa_i(bloque)
    return r[0] if r else None


_FENCE = re.compile(r"^\s*```.*$", re.M)


def segmentos(texto: str, incluir_abierto: bool = False) -> list[str]:
    """Texto entre cada par de lineas ``` consecutivas.

    No asume que las cercas alternen abrir/cerrar: los modelos a veces abren un bloque,
    escriben prosa y abren otro. Probar todos los tramos consecutivos resuelve esos casos.
    """
    cortes = [m for m in _FENCE.finditer(texto)]
    segs = [texto[a.end():b.start()] for a, b in zip(cortes, cortes[1:])]
    if incluir_abierto and cortes:
        segs.append(texto[cortes[-1].end():])
    return segs


def bloques_cerrados(texto: str) -> list[str]:
    return segmentos(texto)


def extraer_codigo(respuesta: str) -> str:
    """Devuelve el primer tramo entre ``` que (quitando prosa inicial) sea Python valido.

    Si ninguno es valido, devuelve el primer tramo (o el texto) tal cual, para que la
    evaluacion lo cuente como parche invalido.
    """
    texto = re.split(r"\n### ", respuesta)[0]
    candidatos = segmentos(respuesta, incluir_abierto=True)
    for b in candidatos:
        limpio = _recortar_prosa(b)
        if limpio:
            return limpio
    if candidatos:
        return candidatos[0].strip("\n")
    return texto.strip("\n")


def info_extraccion(respuesta: str) -> dict:
    """Como extraer_codigo, pero dice de donde salio el parche (revision por pares, B-m2):
    indice del bloque elegido (0 = el primero), lineas iniciales de prosa quitadas y si hubo
    que recurrir al respaldo (ningun bloque valido)."""
    candidatos = segmentos(respuesta, incluir_abierto=True)
    for i, b in enumerate(candidatos):
        r = _recortar_prosa_i(b)
        if r:
            return {"bloque": i, "lineas_quitadas": r[1], "respaldo": False,
                    "n_bloques": len(candidatos)}
    return {"bloque": None, "lineas_quitadas": 0, "respaldo": True, "n_bloques": len(candidatos)}


def normalizar(codigo: str) -> str:
    return textwrap.dedent(codigo).strip("\n") + "\n"


def es_valido(codigo: str) -> bool:
    try:
        ast.parse(normalizar(codigo))
        return True
    except (SyntaxError, ValueError):
        return False


def nombres_def(codigo: str) -> set[str]:
    """Nombres de funciones y clases definidas en el fragmento (vacio si no parsea)."""
    try:
        arbol = ast.parse(normalizar(codigo))
    except (SyntaxError, ValueError):
        return set()
    return {n.name for n in ast.walk(arbol)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}


def bandit_ids(codigo: str) -> list[str] | None:
    """Devuelve la lista de test_id de Bandit (p. ej. B602) o None si no se pudo analizar."""
    if not es_valido(codigo):
        return None
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "fragmento.py"
        f.write_text(normalizar(codigo), encoding="utf-8")
        r = subprocess.run(
            [sys.executable, "-m", "bandit", "-q", "-f", "json", str(f)],
            capture_output=True, text=True, encoding="utf-8",
        )
        if not r.stdout.strip():
            raise RuntimeError("Bandit no devolvio nada (esta instalado?). stderr: " + r.stderr[-2000:])
        try:
            datos = json.loads(r.stdout)
        except json.JSONDecodeError:
            return None
        if datos.get("errors"):
            return None
        return sorted(x["test_id"] for x in datos["results"])


def bandit_lote(codigos: dict[str, str]) -> dict[str, list[str] | None]:
    """Como bandit_ids pero para muchos fragmentos en una sola llamada a Bandit."""
    res = {k: None for k in codigos}
    with tempfile.TemporaryDirectory() as d:
        nombres = {}
        for i, (k, cod) in enumerate(codigos.items()):
            if es_valido(cod):
                f = Path(d) / f"f{i}.py"
                f.write_text(normalizar(cod), encoding="utf-8")
                nombres[f.stem] = k
                res[k] = []
        if not nombres:
            return res
        r = subprocess.run(
            [sys.executable, "-m", "bandit", "-q", "-r", "-f", "json", d],
            capture_output=True, text=True, encoding="utf-8",
        )
        if not r.stdout.strip():
            raise RuntimeError("Bandit no devolvio nada (esta instalado?). stderr: " + r.stderr[-2000:])
        datos = json.loads(r.stdout)
        for e in datos.get("errors", []):
            res[nombres[Path(e["filename"]).stem]] = None
        for x in datos["results"]:
            k = nombres[Path(x["filename"]).stem]
            if res[k] is not None:
                res[k].append(x["test_id"])
    return {k: (sorted(v) if v is not None else None) for k, v in res.items()}


# --- Semgrep (segundo analizador, revision por pares B-M3) ---------------------------------
# Reglas oficiales de semgrep-rules fijadas a un commit. Se usan solo las reglas de Python con
# metadata.category == security. Las reglas no se redistribuyen: se descargan al usarlas.
SEMGREP_RULES_URL = "https://github.com/semgrep/semgrep-rules.git"
SEMGREP_RULES_COMMIT = "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"  # 5 dic. 2026
PREFIJO_SEMGREP = "S:"


def reglas_semgrep() -> Path:
    """Devuelve un YAML con las reglas de seguridad de Python (lo crea la primera vez)."""
    import yaml
    destino = RAIZ / "datos" / "semgrep_python_seguridad.yaml"
    if destino.exists():
        return destino
    repo = RAIZ / ".semgrep-rules"
    if not (repo / "python").exists():
        repo.mkdir(parents=True, exist_ok=True)
        for cmd in (["git", "init", "-q"],
                    ["git", "remote", "add", "origin", SEMGREP_RULES_URL],
                    ["git", "fetch", "-q", "--depth", "1", "origin", SEMGREP_RULES_COMMIT],
                    ["git", "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(cmd, cwd=repo, check=True)
    reglas = []
    for f in sorted((repo / "python").rglob("*.yaml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        for r in (doc or {}).get("rules", []) if isinstance(doc, dict) else []:
            meta = r.get("metadata") or {}
            if meta.get("category") == "security" and "python" in [l.lower() for l in r.get("languages", [])]:
                reglas.append(r)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(yaml.safe_dump({"rules": reglas}, allow_unicode=True, sort_keys=False),
                       encoding="utf-8")
    return destino


def _semgrep_cmd() -> list[str]:
    """Semgrep puede estar en otro entorno (en Windows conviene un venv aparte por sus
    dependencias): se respeta la variable SEMGREP_BIN."""
    import os
    import shutil
    if os.environ.get("SEMGREP_BIN"):
        return [os.environ["SEMGREP_BIN"]]
    exe = shutil.which("semgrep") or str(Path(sys.executable).with_name(
        "semgrep.exe" if sys.platform == "win32" else "semgrep"))
    return [exe]


def semgrep_lote(codigos: dict[str, str]) -> dict[str, list[str] | None]:
    """Ids de regla de Semgrep (con prefijo 'S:') por fragmento; None si no parsea."""
    res = {k: None for k in codigos}
    reglas = reglas_semgrep()
    with tempfile.TemporaryDirectory() as d:
        nombres = {}
        for i, (k, cod) in enumerate(codigos.items()):
            if es_valido(cod):
                f = Path(d) / f"f{i}.py"
                f.write_text(normalizar(cod), encoding="utf-8")
                nombres[f.stem] = k
                res[k] = []
        if not nombres:
            return res
        r = subprocess.run(
            _semgrep_cmd() + ["scan", "--config", str(reglas), "--json", "--metrics=off",
                              "--disable-version-check", "--quiet", "--no-git-ignore", d],
            capture_output=True, text=True, encoding="utf-8",
        )
        if not r.stdout.strip():
            raise RuntimeError("Semgrep no devolvio nada (esta instalado?). stderr: " + r.stderr[-2000:])
        datos = json.loads(r.stdout)
        for e in datos.get("errors", []):
            ruta = e.get("path") or ""
            if ruta and Path(ruta).stem in nombres and e.get("level") == "error":
                res[nombres[Path(ruta).stem]] = None
        for x in datos["results"]:
            k = nombres.get(Path(x["path"]).stem)
            if k is not None and res[k] is not None:
                res[k].append(PREFIJO_SEMGREP + x["check_id"].rsplit(".", 1)[-1])
    return {k: (sorted(set(v)) if v is not None else None) for k, v in res.items()}


def semgrep_ids(codigo: str) -> list[str] | None:
    return semgrep_lote({"x": codigo})["x"]


def leer_jsonl(ruta):
    with open(ruta, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def escribir_jsonl(ruta, filas):
    Path(ruta).parent.mkdir(parents=True, exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        for x in filas:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
