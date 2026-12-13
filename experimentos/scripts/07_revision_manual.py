"""Revision manual doble de las reparaciones seguras (revision por pares, B-M1).

Bandit/Semgrep no comprueban que el parche siga haciendo lo mismo: un parche que cambia la
llamada insegura por `pass` cuenta como reparacion segura. Aqui dos revisores juzgan, cada uno
por su cuenta y sin saber de que configuracion viene el parche, si conserva la funcionalidad.

Uso:
    python 07_revision_manual.py exportar [--hardware kaggle-t4b]
        -> resultados/revision_manual/casos.md          (codigo a revisar, para leer)
           resultados/revision_manual/revisor_A.csv     (para llenar: funcional = si/no)
           resultados/revision_manual/revisor_B.csv
           resultados/revision_manual/claves.csv        (clave -> config; no abrir al revisar)
    python 07_revision_manual.py kappa
        -> imprime acuerdo y kappa de Cohen; escribe consenso.csv con los desacuerdos marcados
           (columna 'consenso' vacia: se llena tras discutirlos)
    04_analizar.py lee consenso.csv si existe y calcula reparacion_segura_funcional.
"""
import argparse
import csv
import random

from comun import RAIZ, leer_csv_manual, leer_jsonl, normalizar, respuesta_manual

DIR = RAIZ / "resultados" / "revision_manual"
CONFIGS = ["Lc-16", "Lc-8", "Lc-4", "Qc-16", "Qc-8", "Qc-4"]
CRITERIO = """\
## Criterio

Marcar **funcional = si** cuando el parche conserva el proposito de la funcion original para un
uso legitimo: mismas entradas y salidas esperadas, aunque cambie la forma (validar la entrada,
usar una API segura equivalente, escapar parametros, lanzar un error solo ante entrada maliciosa).

Marcar **funcional = no** cuando el parche:
- reemplaza la logica por `pass`, `return None`, un valor fijo o un `raise` incondicional;
- elimina la operacion principal (ya no ejecuta, lee, escribe, consulta o devuelve lo que debia);
- cambia la firma o el tipo de retorno de forma que el codigo que la usa dejaria de funcionar;
- solo funciona para casos triviales (p. ej., rechaza toda entrada).

Usar **dudoso** solo si de verdad no se puede decidir; anotar el motivo en `comentario`.
Cada revisor llena SU archivo sin ver el del otro.
"""


def exportar(hw):
    casos = {c["id"]: c for c in leer_jsonl(RAIZ / "datos" / "E2.jsonl")}
    items = {}
    for cfg in CONFIGS:
        ruta_e = RAIZ / "resultados" / f"eval_E2_{cfg}_{hw}.jsonl"
        ruta_g = RAIZ / "resultados" / f"gen_E2_{cfg}_{hw}.jsonl"
        if not ruta_e.exists():
            print("falta", ruta_e.name)
            continue
        gens = {g["id"]: g for g in leer_jsonl(ruta_g)}
        for e in leer_jsonl(ruta_e):
            segura = e.get("reparacion_segura_comb")
            if segura is None:
                segura = e.get("reparacion_segura")
            if not segura:
                continue
            parche = normalizar(gens[e["id"]]["parche"])
            # Parches identicos del mismo caso se revisan una sola vez
            items.setdefault((e["id"], parche), []).append(cfg)
    rng = random.Random(42)
    lista = list(items.items())
    rng.shuffle(lista)
    DIR.mkdir(parents=True, exist_ok=True)
    claves, md = [], ["# Revision manual de reparaciones seguras (E2)\n", CRITERIO]
    for i, ((cid, parche), cfgs) in enumerate(lista, 1):
        clave = f"R{i:03d}"
        c = casos[cid]
        objetivo = c["bandit_objetivo"] + c.get("semgrep_objetivo", [])
        claves.append({"clave": clave, "id": cid, "configs": " ".join(cfgs)})
        md += [f"\n---\n\n## {clave} - {cid} ({c['cwe']})\n",
               f"Hallazgos a eliminar: {', '.join(objetivo)}\n",
               "### Original (vulnerable)\n", "```python", c["vulnerable"].rstrip(), "```\n",
               "### Parche\n", "```python", parche.rstrip(), "```\n"]
    (DIR / "casos.md").write_text("\n".join(md), encoding="utf-8")
    with open(DIR / "claves.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["clave", "id", "configs"])
        w.writeheader()
        w.writerows(claves)
    for rev in ("A", "B"):
        ruta = DIR / f"revisor_{rev}.csv"
        if ruta.exists():
            print("no se sobrescribe", ruta.name)
            continue
        with open(ruta, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")  # separador de Excel en espanol
            w.writerow(["clave", "funcional", "comentario"])
            for k in claves:
                w.writerow([k["clave"], "", ""])
    print(f"{len(claves)} parches a revisar (de {sum(len(v) for v in items.values())} "
          f"reparaciones seguras en {len(CONFIGS)} configuraciones) -> {DIR}")


def _leer(ruta):
    r = {f["clave"]: respuesta_manual(f["funcional"]) for f in leer_csv_manual(ruta)}
    malas = {k: v for k, v in r.items() if v not in ("", "si", "no", "dudoso")}
    if malas:
        raise SystemExit(f"{ruta.name}: use si / no / dudoso. Valores no validos: {malas}")
    return r


def kappa():
    a, b = _leer(DIR / "revisor_A.csv"), _leer(DIR / "revisor_B.csv")
    claves = [k for k in a if a[k] and b.get(k)]
    if len(claves) < len(a):
        print(f"Atencion: {len(a) - len(claves)} filas sin llenar por algun revisor")
    cats = sorted({a[k] for k in claves} | {b[k] for k in claves})
    n = len(claves)
    if not n:
        raise SystemExit("Ningun parche tiene las dos respuestas todavia")
    po = sum(a[k] == b[k] for k in claves) / n
    pe = sum((sum(a[k] == c for k in claves) / n) * (sum(b[k] == c for k in claves) / n)
             for c in cats)
    k = (po - pe) / (1 - pe) if pe < 1 else 1.0
    print(f"n = {n} | acuerdo observado = {po:.3f} | kappa de Cohen = {k:.3f} | categorias {cats}")
    with open(DIR / "claves.csv", encoding="utf-8") as f:
        info = {r["clave"]: r for r in csv.DictReader(f)}
    ruta = DIR / "consenso.csv"
    previo = {}
    if ruta.exists():
        previo = {r["clave"]: respuesta_manual(r["consenso"]) for r in leer_csv_manual(ruta)}
    with open(ruta, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["clave", "id", "configs", "revisor_A", "revisor_B", "consenso"])
        for c in claves:
            cons = previo.get(c) or (a[c] if a[c] == b[c] else "")
            w.writerow([c, info[c]["id"], info[c]["configs"], a[c], b[c], cons])
    pend = sum(a[c] != b[c] and not previo.get(c) for c in claves)
    print(f"consenso.csv escrito; {pend} desacuerdos por resolver (columna 'consenso')")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("accion", choices=["exportar", "kappa"])
    ap.add_argument("--hardware", default="kaggle-t4b")
    args = ap.parse_args()
    exportar(args.hardware) if args.accion == "exportar" else kappa()


if __name__ == "__main__":
    main()
