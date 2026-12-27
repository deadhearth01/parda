# The on-device model

parda needs no model. `parda setup` or `parda model pull gliner-pii-edge` adds one (49 MB, [knowledgator/gliner-pii-edge-v1.0](https://huggingface.co/knowledgator/gliner-pii-edge-v1.0)); it finds about 3 in 100 values more, mostly unusual names and addresses, and costs tens of milliseconds per new message.

**`parda-pii-edge`** is an India-first fine-tune of it. **Its download is not published yet** (the catalog points at a release that does not exist), so `parda model pull parda-pii-edge` fails until then; `parda model import DIR` installs your own export. It is a GLiNER token-classification model on a 32M-parameter Ettin encoder, small enough to run on any laptop CPU with no GPU and no internet.

- **Training data:** 20,000 synthetic examples (60% Indian, 40% global) across 14 writing styles — Hinglish WhatsApp, KYC forms, tickets, résumés, code, logs and more — with checksum-valid IDs and held-out test names. No real person's data was used. See the [data card](../DATA_CARD.md).
- **Results with the first version of parda's rules** (213 hand-written cases, never seen in training; [details](../bench/README.md)):

| | Base model | **parda-pii-edge** |
|---|---|---|
| Person recall, Indian names | 0.946 | **0.968** |
| Person recall, global names | 0.964 | **1.000** |
| Person precision | 0.934 | **1.000** |
| Address recall / precision | 0.75 / 0.27 | **1.00 / 1.00** |
| Cases with zero leaked values | 0.986 | **0.991** |

- **Why not a big LLM?** Filtering must be instant, private and run on every keystroke-sized message; a 32M model does that in milliseconds on a CPU, while rules with checksums handle structured IDs perfectly. Big generative models are slower, need more memory, and would themselves be another place your data goes.
- **Why fp32?** The INT8 version is 3× smaller, but the ONNX Runtime bundled today mis-executes it; it ships once the runtime is upgraded. Full story in the [model card](../MODEL_CARD.md).

`parda model list` shows installed models; `parda model use parda-pii-edge` switches to it; `parda model import DIR` installs your own export (training scripts are in [`training/`](../training/)).
