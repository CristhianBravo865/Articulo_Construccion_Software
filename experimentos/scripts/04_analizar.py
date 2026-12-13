"""Tabla resumen por experimento/configuracion + McNemar, Wilcoxon y Jaccard contra FP16.

Uso:
    python 04_analizar.py           (lee resultados/eval_*.jsonl)
Escribe resultados/resumen.csv y resultados/comparaciones.csv

Comparaciones contra la linea base de 16 bits del mismo prefijo y hardware
(Lc-8 -> Lc-16, Qc-16e -> Qc-16):
  Binarias (McNemar exacta): ver BINARIAS.
  Continuas (Wilcoxon pareada, con correlacion rango-biserial r): E1 codebleu, rouge_l.
  "solo_base"/"solo_comparada": casos en que solo una de las dos acierta (o es mayor).
Ademas, comparaciones de ruido entre hardware (RUIDO_HW): misma configuracion FP16 en dos GPU.

Holm: dentro de cada experimento y linea base, sobre las comparaciones de cuantizacion
(8 y 4 bits); las de ruido se reportan sin corregir (tipo = "ruido").
"""
import numpy as np
import pandas as pd
from scipy.stats import rankdata, wilcoxon
from statsmodels.stats.contingency_tables import mcnemar
from statsmodels.stats.multitest import multipletests

from comun import RAIZ, leer_csv_manual, leer_jsonl, respuesta_manual

BINARIAS = {"E1": ["cambio_valido", "introducida", "introducida_comb"],
            "E2": ["reparacion_segura", "reparacion_segura_sin_imports",
                   "reparacion_segura_comb", "cambio_valido", "introducida",
                   "introducida_comb"]}
CONTINUAS = {"E1": ["codebleu", "rouge_l"], "E2": []}
BOOL = ["valido", "cambio_valido", "identico_vulnerable", "conserva_funciones", "eliminada",
        "introducida", "eliminada_sin_imports", "reparacion_segura_sin_imports",
        "reparacion_segura", "introducida_semgrep", "eliminada_comb", "introducida_comb",
        "reparacion_segura_comb", "ext_respaldo"]
# (base, comparada): misma configuracion FP16 en otra GPU o en otra sesion/version de software.
# kaggle-t4b = corridas de la revision (dic. 2026); kaggle-t4 = corridas de noviembre.
RUIDO_HW = [("Q-16|laptop", "Q-16|kaggle-t4b"),
            ("Lc-16|kaggle-t4", "Lc-16|kaggle-t4b"),
            ("Qc-16|kaggle-t4b", "Qc-16|laptop")]


def rango_biserial(a, b):
    """r = (W+ - W-) / (W+ + W-) sobre d = b - a sin ceros (negativo si b < a)."""
    d = np.asarray(b) - np.asarray(a)
    d = d[d != 0]
    if not len(d):
        return 0.0
    r = rankdata(np.abs(d))
    return float((r[d > 0].sum() - r[d < 0].sum()) / r.sum())


def comparar(df, exp, base, grupo, tipo):
    da = df[df.grupo == base].set_index("id")
    db = df[df.grupo == grupo].set_index("id")
    filas = []
    for var in BINARIAS[exp]:
        if var not in da or var not in db:
            continue
        a, b = da[var].dropna().astype(bool), db[var].dropna().astype(bool)
        ids = a.index.intersection(b.index)
        if not len(ids):
            continue
        a, b = a[ids], b[ids]
        tabla = [[int((a & b).sum()), int((a & ~b).sum())],
                 [int((~a & b).sum()), int((~a & ~b).sum())]]
        p = mcnemar(tabla, exact=True).pvalue
        ra, rb = set(ids[a.values]), set(ids[b.values])
        jac = len(ra & rb) / len(ra | rb) if ra | rb else float("nan")
        filas.append({"experimento": exp, "tipo": tipo, "base": base, "comparada": grupo,
                      "variable": var, "prueba": "McNemar exacta", "n": len(ids),
                      "valor_base": round(a.mean(), 4), "valor_comparada": round(b.mean(), 4),
                      "solo_base": tabla[0][1], "solo_comparada": tabla[1][0],
                      "p": round(p, 4), "efecto_r": None, "jaccard": round(jac, 3)})
    for var in CONTINUAS[exp]:
        a, b = da[var].dropna(), db[var].dropna()
        ids = a.index.intersection(b.index)
        a, b = a[ids], b[ids]
        p = wilcoxon(a, b).pvalue if (a != b).any() else 1.0
        filas.append({"experimento": exp, "tipo": tipo, "base": base, "comparada": grupo,
                      "variable": var, "prueba": "Wilcoxon pareada", "n": len(ids),
                      "valor_base": round(a.mean(), 4), "valor_comparada": round(b.mean(), 4),
                      "solo_base": int((a > b).sum()), "solo_comparada": int((b > a).sum()),
                      "p": round(p, 4), "efecto_r": round(rango_biserial(a, b), 3),
                      "jaccard": None})
    return filas


def main():
    filas = []
    for ruta in sorted((RAIZ / "resultados").glob("eval_*.jsonl")):
        filas += leer_jsonl(ruta)
    df = pd.DataFrame(filas)
    # En E1 hay hunks cuya version vulnerable esta vacia: la correccion crea el archivo entero,
    # asi que no hay codigo que reparar. Se excluyen en todas las configuraciones por igual.
    e1 = leer_jsonl(RAIZ / "datos" / "E1.jsonl")
    excluir = {c["id"] for c in e1 if not c["vulnerable"].strip()}
    df = df[~df["id"].isin(excluir)].copy()
    print(f"E1: {len(excluir)} casos excluidos por codigo vulnerable vacio -> n = {len(e1) - len(excluir)}")
    # Revision manual (07_revision_manual.py): reparacion segura Y funcional segun el consenso
    # de dos revisores. Solo se calcula si el consenso esta completo.
    cons = RAIZ / "resultados" / "revision_manual" / "consenso.csv"
    if cons.exists():
        filas_c = leer_csv_manual(cons)
        if all(r["consenso"].strip() for r in filas_c):
            funcional = {}
            for r in filas_c:
                for cfg in r["configs"].split():
                    funcional[(cfg, r["id"])] = respuesta_manual(r["consenso"]) == "si"
            revisadas = {cfg for cfg, _ in funcional}

            def _rsf(f):
                # solo se revisaron las configuraciones principales de las corridas nuevas
                if (f["experimento"] != "E2" or f["hardware"] != "kaggle-t4b"
                        or f["config"] not in revisadas):
                    return None
                seg = f.get("reparacion_segura_comb")
                if seg is None or (isinstance(seg, float) and np.isnan(seg)):
                    return None
                if not seg:
                    return False
                return funcional.get((f["config"], f["id"]))
            df["reparacion_segura_funcional"] = df.apply(_rsf, axis=1)
            BOOL.append("reparacion_segura_funcional")
            BINARIAS["E2"].insert(0, "reparacion_segura_funcional")
        else:
            print("consenso.csv incompleto: no se calcula reparacion_segura_funcional")
    for col in BOOL + ["codebleu", "rouge_l"]:
        if col not in df:
            df[col] = np.nan
        df[col] = pd.to_numeric(df[col].map(lambda v: np.nan if v is None else float(v)))
    if "ext_lineas_quitadas" in df:
        df["ext_quito_lineas"] = (df["ext_lineas_quitadas"].fillna(0) > 0).astype(float)
        df["ext_no_primer_bloque"] = df["ext_bloque"].map(
            lambda v: np.nan if v is None or pd.isna(v) else float(v > 0))
    df["grupo"] = df["experimento"] + "|" + df["config"] + "|" + df["hardware"]

    g = df.groupby("grupo")
    cols = [c for c in BOOL + ["codebleu", "rouge_l", "ext_quito_lineas", "ext_no_primer_bloque",
                               "segundos"] if c in df]
    resumen = g[cols].mean()
    resumen.insert(0, "n", g["id"].count())
    for var in ["reparacion_segura", "reparacion_segura_comb"]:
        resumen["n_" + var] = g[var].count()
    resumen["tok_por_seg"] = g["tokens_generados"].sum() / g["segundos"].sum()
    resumen["vram_pico_mib"] = g["vram_pico_mib"].max()
    resumen = resumen.round(4)
    resumen.to_csv(RAIZ / "resultados" / "resumen.csv")
    print(resumen.to_string())

    comps = []
    for grupo in resumen.index:
        exp, config, hw = grupo.split("|")
        pref, nivel = config.split("-")
        base = f"{exp}|{pref}-16|{hw}"
        if grupo == base or base not in resumen.index:
            continue
        tipo = "cuantizacion" if nivel in ("8", "4") else "ruido"
        comps += comparar(df, exp, base, grupo, tipo)
    for b, c in RUIDO_HW:
        for exp in ("E1", "E2"):
            if f"{exp}|{b}" in resumen.index and f"{exp}|{c}" in resumen.index:
                comps += comparar(df, exp, f"{exp}|{b}", f"{exp}|{c}", "ruido")
    if comps:
        c = pd.DataFrame(comps)
        c["p_holm"] = np.nan
        m = c.tipo == "cuantizacion"
        for _, idx in c[m].groupby(["experimento", "base"]).groups.items():
            c.loc[idx, "p_holm"] = multipletests(c.loc[idx, "p"], method="holm")[1].round(4)
        c.to_csv(RAIZ / "resultados" / "comparaciones.csv", index=False)
        print("\n" + c.to_string(index=False))


if __name__ == "__main__":
    main()
