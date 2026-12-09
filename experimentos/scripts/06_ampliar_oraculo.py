"""Amplia el oraculo de seguridad con Semgrep (revision por pares, B-M3).

- E1: anade los hallazgos de Semgrep de la version vulnerable y de la corregida
  (sin cambiar los casos).
- E2: reconstruye el conjunto con las funciones de SecurityEval en las que Bandit O Semgrep
  reportan al menos un hallazgo. Los 49 casos originales (con hallazgo de Bandit) conservan su
  id y sus campos de Bandit, asi que las metricas solo-Bandit siguen siendo comparables.

Uso (despues de 01_preparar_dataset.py, o con datos/E1.jsonl ya presente):
    python 06_ampliar_oraculo.py
Reescribe datos/E1.jsonl y datos/E2.jsonl y anade claves a datos/embudo.json
"""
import json
import urllib.request

from comun import RAIZ, bandit_lote, escribir_jsonl, leer_jsonl, normalizar, semgrep_lote

URL_SECURITYEVAL = "https://raw.githubusercontent.com/s2e-lab/SecurityEval/main/dataset.jsonl"


def main():
    ruta_embudo = RAIZ / "datos" / "embudo.json"
    embudo = json.loads(ruta_embudo.read_text(encoding="utf-8")) if ruta_embudo.exists() else {}

    # E1: solo se anaden campos
    e1 = leer_jsonl(RAIZ / "datos" / "E1.jsonl")
    s_v = semgrep_lote({c["id"]: c["vulnerable"] for c in e1})
    s_c = semgrep_lote({c["id"]: c["corregido"] for c in e1})
    for c in e1:
        c["semgrep_vulnerable"] = s_v[c["id"]] or []
        c["semgrep_corregido"] = s_c[c["id"]] or []
        c["semgrep_objetivo"] = sorted(set(c["semgrep_vulnerable"]) - set(c["semgrep_corregido"]))
    embudo["E1_con_hallazgo_semgrep"] = sum(bool(c["semgrep_vulnerable"]) for c in e1)
    embudo["E1_con_objetivo_bandit_o_semgrep"] = sum(
        bool(c["bandit_objetivo"] or c["semgrep_objetivo"]) for c in e1 if c["vulnerable"].strip())
    escribir_jsonl(RAIZ / "datos" / "E1.jsonl", e1)

    # E2: Bandit o Semgrep
    with urllib.request.urlopen(URL_SECURITYEVAL) as r:
        filas = [json.loads(l) for l in r.read().decode("utf-8").splitlines() if l.strip()]
    codigos = {x["ID"]: x["Insecure_code"] for x in filas}
    b = bandit_lote(codigos)
    s = semgrep_lote(codigos)
    casos = []
    for x in filas:
        ids_b, ids_s = b[x["ID"]] or [], s[x["ID"]] or []
        if ids_b or ids_s:
            casos.append({"id": "E2-" + x["ID"].removesuffix(".py"),
                          "cwe": x["ID"].split("_")[0],
                          "vulnerable": normalizar(x["Insecure_code"]),
                          "corregido": None,
                          "bandit_vulnerable": ids_b,
                          "bandit_objetivo": sorted(set(ids_b)),
                          "semgrep_vulnerable": ids_s,
                          "semgrep_objetivo": sorted(set(ids_s))})
    embudo["E2_securityeval_total"] = len(filas)
    embudo["E2_con_hallazgo_bandit"] = sum(bool(c["bandit_objetivo"]) for c in casos)
    embudo["E2_con_hallazgo_semgrep"] = sum(bool(c["semgrep_objetivo"]) for c in casos)
    embudo["E2_con_hallazgo_ambos"] = sum(bool(c["bandit_objetivo"] and c["semgrep_objetivo"])
                                          for c in casos)
    embudo["E2_con_hallazgo_bandit_o_semgrep"] = len(casos)
    import subprocess
    from comun import SEMGREP_RULES_COMMIT, _semgrep_cmd
    embudo["semgrep_version"] = subprocess.run(_semgrep_cmd() + ["--version"], capture_output=True,
                                               text=True).stdout.strip()
    embudo["semgrep_rules_commit"] = SEMGREP_RULES_COMMIT
    escribir_jsonl(RAIZ / "datos" / "E2.jsonl", casos)
    ruta_embudo.write_text(json.dumps(embudo, indent=2), encoding="utf-8")
    print(json.dumps(embudo, indent=2))


if __name__ == "__main__":
    main()
