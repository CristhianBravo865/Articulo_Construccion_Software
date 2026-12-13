# Manual de despliegue y reproducción

**Artículo:** *Impacto de la cuantización en la reparación automática de vulnerabilidades mediante modelos de lenguaje de código*
**Autores:** Cristhian Matías Bravo Arredondo y Adrian Uriel Viviano Bustamante (UNSA)
**Repositorio:** https://github.com/CristhianBravo865/Articulo_Construccion_Software (rama `revision-pares`, carpeta `experimentos`)

El proyecto no es una aplicación que se despliegue en un servidor: es un conjunto de scripts de Python que generan parches con dos modelos de lenguaje de código, los evalúan y producen las tablas del artículo. Este manual explica cómo volver a ejecutarlo.

## 1. Requisitos

| Recurso | Mínimo |
|---|---|
| GPU NVIDIA con CUDA | 16 GB para CodeLlama-7B en FP16 (por ejemplo, una T4 de Kaggle); 4 GB bastan para Qwen2.5-Coder-1.5B |
| Python | 3.10 a 3.13 |
| Disco | unos 20 GB (modelos de Hugging Face y FixMe) |
| Internet | para descargar modelos, FixMe (Zenodo) y SecurityEval |

Si no se quiere generar parches, los pasos 5 y 6 funcionan sin GPU con los resultados ya incluidos en `experimentos/resultados/`.

## 2. Estructura

```
experimentos/
  config.yaml            configuraciones (modelo, bits, plantilla, dtype)
  requirements.txt       dependencias
  datos/                 E1.jsonl (141 casos), E2.jsonl (62 casos), embudo.json
  scripts/
    01_preparar_dataset.py   construye E1 desde FixMe y E2 desde SecurityEval
    02_generar_parches.py    genera los parches de una configuración
    03_evaluar.py            validez, Bandit, Semgrep, CodeBLEU, ROUGE-L
    04_analizar.py           tablas, McNemar, Wilcoxon, Holm, Jaccard
    05_medir_costo.py        memoria y ms/token (RQ3)
    06_ampliar_oraculo.py    agrega Semgrep y reconstruye E2
    07_revision_manual.py    exporta la revisión manual y calcula kappa
  kaggle_revision.ipynb  corrida completa en Kaggle (2 x T4)
  resultados/            parches, evaluaciones, resumen.csv, comparaciones.csv
```

## 3. Instalación

```bash
git clone -b revision-pares https://github.com/CristhianBravo865/Articulo_Construccion_Software.git
cd Articulo_Construccion_Software/experimentos
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements.txt
pip install --no-deps codebleu==0.7.0
```

Semgrep se instala en un entorno aparte porque fija versiones que chocan con las demás dependencias:

```bash
pip install uv
uv venv /tmp/sg && uv pip install --python /tmp/sg/bin/python semgrep==1.188.0
export SEMGREP_BIN=/tmp/sg/bin/semgrep          # Windows: $env:SEMGREP_BIN = "...\semgrep.exe"
```

## 4. Preparar los datos (opcional)

`datos/E1.jsonl` y `datos/E2.jsonl` ya están en el repositorio. Para reconstruirlos:

```bash
wget -O /tmp/FixMe-v1.db "https://zenodo.org/records/10955342/files/FixMe-v1.db?download=1"
cd scripts
python 01_preparar_dataset.py --fixme /tmp/FixMe-v1.db
python 06_ampliar_oraculo.py
```

`datos/embudo.json` debe indicar 150 casos en la muestra de E1 y 62 funciones en E2.

## 5. Generar y evaluar parches

Desde `experimentos/scripts`, para cada experimento (`E1`, `E2`) y configuración de `config.yaml`:

```bash
python 02_generar_parches.py --experimento E2 --config Lc-4 --hardware mi-gpu
python 05_medir_costo.py --config Lc-4 --hardware mi-gpu
python 03_evaluar.py ../resultados/gen_*.jsonl
python 04_analizar.py
```

Configuraciones principales del artículo: `Lc-16`, `Lc-8`, `Lc-4` (CodeLlama-7B) y `Qc-16`, `Qc-8`, `Qc-4` (Qwen2.5-Coder). Línea base de ruido: `Lc-16b`, `Lc-16e`, `Qc-16b`, y `Qc-16` con `--hardware laptop`. La generación es reanudable: si se interrumpe, al volver a ejecutar continúa donde quedó.

**En Kaggle** (como en el artículo): crear un notebook con GPU T4 x2 e Internet activado, importar `experimentos/kaggle_revision.ipynb` y ejecutar *Save & Run All*. Al terminar, el notebook deja `resultados_revision.zip` en la pestaña Output.

## 6. Resultados

`04_analizar.py` escribe:

- `resultados/resumen.csv`: métricas por experimento y configuración (Tablas III y IV).
- `resultados/comparaciones.csv`: valores p, p ajustados por Holm, tamaño del efecto y Jaccard (RQ1, RQ2 y RQ4).

La revisión manual de funcionalidad está en `resultados/revision_manual/` (respuestas de cada revisor, consenso y `claves.csv`, que vincula cada parche con su configuración). Para recalcular el kappa:

```bash
python 07_revision_manual.py kappa
```

## 7. Problemas conocidos

- `codebleu` debe instalarse con `--no-deps`; con otras versiones de tree-sitter falla con `TypeError: an integer is required`.
- En Kaggle no existe `ensurepip`, por eso el entorno de Semgrep se crea con `uv`.
- Qwen2.5-Coder en FP16 con atención *eager* (`Qc-16e`) produce salidas inválidas en la T4; está excluida del análisis.
