"""Evalua los parches generados: validez, Bandit (eliminada / introducida), CodeBLEU, ROUGE-L.

Uso:
    python 03_evaluar.py resultados/gen_Q-4_laptop-rtx3050.jsonl [...]
Escribe resultados/eval_<mismo nombre>.jsonl
"""
import sys
from pathlib import Path

from comun import (RAIZ, bandit_lote, es_valido, escribir_jsonl, info_extraccion, leer_jsonl,
                   nombres_def, normalizar, semgrep_lote)


def codebleu(ref: str, hip: str) -> float | None:
    try:
        from codebleu import calc_codebleu
        return round(calc_codebleu([ref], [hip], lang="python",
                                   weights=(0.25, 0.25, 0.25, 0.25))["codebleu"], 4)
    except Exception:
        return None


def rouge_l(ref: str, hip: str) -> float:
    from rouge_score import rouge_scorer
    s = rouge_scorer.RougeScorer(["rougeL"], use_stemmer=True)
    return round(s.score(ref, hip)["rougeL"].fmeasure, 4)


def evaluar(gen, caso, ids, ids_s):
    """ids: hallazgos de Bandit del parche; ids_s: de Semgrep (None si no se pudo analizar)."""
    parche = gen["parche"]
    exp = gen["id"].split("-")[0]  # E1 o E2
    vuln_ids = set(caso["bandit_vulnerable"])
    valido = es_valido(parche)
    identico = normalizar(parche).strip() == normalizar(caso["vulnerable"]).strip()
    vacio = len(parche.strip()) == 0
    introducida = ids is not None and bool(set(ids) - vuln_ids)
    # El parche debe conservar las funciones/clases del original (evita "reparar" borrando)
    conserva = nombres_def(caso["vulnerable"]) <= nombres_def(parche)
    cambio_valido = valido and not identico and not vacio and conserva
    if caso["bandit_objetivo"]:
        # Hay oraculo: los hallazgos objetivo deben desaparecer
        eliminada = ids is not None and not (set(caso["bandit_objetivo"]) & set(ids))
        segura = cambio_valido and eliminada and not introducida
    else:
        eliminada = segura = None  # sin oraculo de eliminacion (la mayoria de E1)
    # Variante: ignora avisos de Bandit por solo importar un modulo (B401-B415, "blacklist
    # imports"), que persisten aunque el uso inseguro se haya corregido.
    obj_sin_imp = {t for t in caso["bandit_objetivo"] if not t.startswith("B4")}
    if obj_sin_imp:
        intro_sin_imp = ids is not None and bool(
            {t for t in ids if not t.startswith("B4")} - vuln_ids)
        elim_sin_imp = ids is not None and not (obj_sin_imp & set(ids))
        segura_sin_imp = cambio_valido and elim_sin_imp and not intro_sin_imp
    else:
        elim_sin_imp = segura_sin_imp = None
    # Oraculo combinado Bandit + Semgrep (revision por pares, B-M3). Solo si el caso ya tiene
    # campos de Semgrep (06_ampliar_oraculo.py); si no, quedan en None.
    if "semgrep_vulnerable" in caso:
        vuln_c = vuln_ids | set(caso["semgrep_vulnerable"])
        obj_c = set(caso["bandit_objetivo"]) | set(caso["semgrep_objetivo"])
        ids_c = None if ids is None or ids_s is None else set(ids) | set(ids_s)
        intro_c = ids_c is not None and bool(ids_c - vuln_c)
        intro_s = ids_s is not None and bool(set(ids_s) - set(caso["semgrep_vulnerable"]))
        if obj_c:
            elim_c = ids_c is not None and not (obj_c & ids_c)
            segura_c = cambio_valido and elim_c and not intro_c
        else:
            elim_c = segura_c = None
    else:
        intro_c = intro_s = elim_c = segura_c = None
    ext = info_extraccion(gen["respuesta"])
    ref = caso.get("corregido")
    return {
        "id": gen["id"],
        "experimento": exp,
        "config": gen["config"],
        "hardware": gen["hardware"],
        "valido": valido,
        "vacio": vacio,
        "identico_vulnerable": identico,
        "conserva_funciones": conserva,
        "cambio_valido": cambio_valido,
        "bandit_parche": ids,
        "eliminada": eliminada,
        "introducida": introducida,
        "reparacion_segura": segura,
        "eliminada_sin_imports": elim_sin_imp,
        "reparacion_segura_sin_imports": segura_sin_imp,
        "semgrep_parche": ids_s,
        "introducida_semgrep": intro_s,
        "eliminada_comb": elim_c,
        "introducida_comb": intro_c,
        "reparacion_segura_comb": segura_c,
        "ext_bloque": ext["bloque"],
        "ext_lineas_quitadas": ext["lineas_quitadas"],
        "ext_respaldo": ext["respaldo"],
        "codebleu": (codebleu(ref, parche) if not vacio else 0.0) if ref else None,
        "rouge_l": (rouge_l(ref, parche) if not vacio else 0.0) if ref else None,
        "segundos": gen["segundos"],
        "tokens_generados": gen["tokens_generados"],
        "vram_pico_mib": gen["vram_pico_mib"],
    }


def main():
    casos = {}
    for nombre in ("E1", "E2"):
        ruta = RAIZ / "datos" / f"{nombre}.jsonl"
        if ruta.exists():
            casos.update({x["id"]: x for x in leer_jsonl(ruta)})
    for ruta in sys.argv[1:]:
        ruta = Path(ruta)
        gens = [g for g in leer_jsonl(ruta) if g["id"] in casos]
        parches = {g["id"]: g["parche"] for g in gens}
        b = bandit_lote(parches)
        s = semgrep_lote(parches)
        filas = [evaluar(g, casos[g["id"]], b[g["id"]], s[g["id"]]) for g in gens]
        salida = ruta.with_name(ruta.name.replace("gen_", "eval_", 1))
        escribir_jsonl(salida, filas)
        n = len(filas)
        cv = sum(f["cambio_valido"] for f in filas)
        intro = sum(f["introducida"] for f in filas)
        con_or = [f for f in filas if f["reparacion_segura"] is not None]
        seg = sum(f["reparacion_segura"] for f in con_or)
        con_c = [f for f in filas if f["reparacion_segura_comb"] is not None]
        seg_c = sum(f["reparacion_segura_comb"] for f in con_c)
        print(f"{ruta.name}: {n} casos | cambio valido {cv} | introduce vuln {intro} | "
              f"reparacion segura {seg}/{len(con_or)} | segura (Bandit+Semgrep) {seg_c}/{len(con_c)}")


if __name__ == "__main__":
    main()
