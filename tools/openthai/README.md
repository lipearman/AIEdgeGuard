# OpenThai models on this box

Installed 2026-11-21 on llm-server (RTX 2060 12 GB, 32 GB RAM, Ollama 0.40.17, Python 3.12).

| #   | Model                         | How it runs                   | Where                               | Measured                 |
| --- | ----------------------------- | ----------------------------- | ----------------------------------- | ------------------------ |
| 1   | OpenThai2.1-OCR-Text 20261118 | ONNX Runtime, CPU             | `tools/openthai/ocr-text/`          | 0.57 s/page, ~0.98 conf  |
| 2   | ChindaMT-4B (Thai↔EN MT)      | Ollama (`chindamt:4b`)        | Ollama                              | 76–79 tok/s, 3.0 GB VRAM |
| 3   | OpenThai 2.1 Bolt E4B         | Ollama (`openthai-bolt:4b`)   | Ollama                              | 65 tok/s, 3.1 GB VRAM    |
| 4   | OpenThai-SystemOne 0.8B       | Python (`openthai-systemone`) | `D:\models\openthai\systemone-0.8b` | 725 ms/infer, CUDA       |

---

## 1. OCR-Text (ONNX, CPU only)

```powershell
python tools/openthai/ocr_demo.py                 # renders a Thai invoice and reads it
python tools/openthai/ocr_demo.py page.png        # or any image
```

Renders a sample with PIL then runs the official runtime. Library use:

```python
import sys; sys.path.insert(0, "tools/openthai/ocr-text")
from runtime.line_engine import LineOCR

ocr = LineOCR("tools/openthai/ocr-text", threads=4)
r = ocr.read("page.png")        # path, bytes, BGR ndarray, PIL image
print(r["text"])               # reading order, columns one after another
r["lines"]                     # [{text, confidence, row, box}]
```

- Needs: `numpy`, `opencv-python-headless` (or any cv2), `pyclipper`, `onnxruntime` (OpenVINO optional but faster on Intel).
- Licence Apache-2.0, 1.6M params, ~450 MB RAM per worker.
- Throughput: run **one process per core with `threads=1`** — threads stop scaling past ~2 cores (GIL).

## 2. ChindaMT-4B — Thai ↔ English translation

```powershell
ollama run chindamt:4b "Translate Thai to English.`nTH: วันนี้อากาศดีมาก"
```

Prompt format matters (it is how the model was trained). Both directions:

```
Translate English to Thai.
EN: <text>
```

```
Translate Thai to English.
TH: <text>
```

Auxiliary rules can be added in the prompt (terminology, register, length, output format).
GGUF by `mradermacher` (Q4_K_M 3.4 GB) because the official repo ships safetensors only.

## 3. OpenThai 2.1 Bolt E4B — general Thai assistant

```powershell
ollama run openthai-bolt:4b --think=false "ประเทศไทยมีกี่จังหวัด"
```

**Use `--think=false`.** This model produces a long reasoning channel first
(`<|channel>thought`); with a small `num_predict` you only get the thinking text.
API equivalent: `{"model":"openthai-bolt:4b","prompt":"...","think":false}`.

Multimodal (image + audio) needs the projector:

```powershell
ollama pull hf.co/iapp/OpenThai2.1-Nemotron-3.5-Bolt-E4B-GGUF:Q4_K_M   # already pulled
# mmproj file: hf.co/iapp/OpenThai2.1-Nemotron-3.5-Bolt-E4B-GGUF:latest → mmproj-OpenThai-2.1-Bolt-E4B-F16.gguf
```

Text-only use does not need it.

## 4. OpenThai-SystemOne — decision model (alert triage)

```powershell
python tools/openthai/systemone_demo.py
python tools/openthai/systemone_demo.py --json
```

Example output for a WAF LFI alert:

```
layer          -> waf  (conf 0.891)  [waf=0.978, network_ids=0.014, edr=0.008]
severity       -> 2.19  (conf 0.570)
real_attack    -> p(yes) 0.772
```

It does **not generate text**: `choice` (up to 255 options), `score` (ordered
scale, fractional), `noul` (p(yes)) — all in one forward pass.

### Why this runs on pip and not on Ollama

`POST /v1/systemone` on Ollama 0.40.17 rejects every build of the model:

```
model "iapp/openthai-systemone:0.8b" is not a llama.cpp decision model
```

Tried: `iapp/openthai-systemone:0.8b`, `hf.co/iapp/OpenThai-SystemOne-Ollama:Q8_0`
and the older `:0.8b-q4_K_M`. The manifests declare `"requires":"0.35.0"` and the
GGUF reports only `tools/thinking/completion` capabilities — no decision head, so
newer Ollama refuses it. `iapp/openthai-systemone:0.8b` (811 MB) is left pulled in
case a later Ollama release fixes the detection; otherwise remove it.

Optimisation note: `causal_conv1d` and `flash-linear-attention` are not installed,
so transformers falls back to reference kernels (~13 s load, 725 ms first inference).
Installing both on Windows is non-trivial (triton); only do it if triage latency matters.

---

## Disk layout

| Path                                 | Size                                            |
| ------------------------------------ | ----------------------------------------------- |
| `tools/openthai/ocr-text/`           | ~4.7 MB (models + runtime)                      |
| `tools/openthai/*.py`                | demo scripts                                    |
| `D:\models\openthai\systemone-0.8b\` | ~1.6 GB                                         |
| Ollama blobs                         | `chindamt:4b` 3.4 GB, `openthai-bolt:4b` 6.3 GB |

Override the SystemOne weights location with `OPENTHAI_MODELS_DIR`.

## Licences

| Model       | Licence                        |
| ----------- | ------------------------------ |
| OCR-Text    | Apache-2.0                     |
| ChindaMT-4B | Apache-2.0                     |
| Bolt E4B    | OpenMDW-1.1 (`license: other`) |
| SystemOne   | Apache-2.0                     |
