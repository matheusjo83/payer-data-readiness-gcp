"""SD-02 probe: feed the advisories' primitives to Checkov's own evaluate() (local, offline).

Run with the Checkov venv: .tools/checkov-venv/bin/python -I tools/security/sd02_probe.py
A probe, not a proof: it shows these payloads fail under Checkov's configuration only."""
import json, sys
from checkov.terraform.graph_builder.variable_rendering.safe_eval_functions import evaluate, get_asteval
payloads = {
    "GHSA-9w56 numpy ctypes primitive": "zeros(1, dtype=int32).ctypes.shape._type_",
    "GHSA-89v8 raise SystemExit": "raise SystemExit(3)",
    "GHSA-89v8 BaseException via lambda": "(lambda: (_ for _ in ()).throw(SystemExit(3)))()",
    "dunder access": "().__class__.__bases__",
}
out = {}
for name, p in payloads.items():
    try:
        r = evaluate(p)
        out[name] = {"result": repr(r)[:80], "process_survived": True}
    except BaseException as exc:  # noqa: BLE001
        out[name] = {"raised": type(exc).__name__, "process_survived": not isinstance(exc, (SystemExit, KeyboardInterrupt))}
a = get_asteval()
out["config"] = {"numpy_symbols": [k for k in ("zeros", "array", "ndarray") if k in a.symtable]}
print(json.dumps(out, indent=1))
