"""Local harness for the Cloud Workflows definitions (backlog 0.3-07). Offline, standard library
plus PyYAML. It interprets the **subset** of the Workflows syntax this project uses — `assign`,
`for`/`value`/`in`, `try`/`retry`/`except`, `call` (connectors injected as Python callables, or
subworkflows), `switch` with `condition` + `return` or `assign` (optionally `next: continue`),
`return` — with `${...}` expressions limited to literals (lists too), names, attribute and index
access, `+ == != > < and or not in`, and the functions `sys.get_env`, `text.split`, `list.concat`,
`map.get` (key or key list; null when absent), `default`, `len`. Anything else is rejected, not
approximated. A missing key in attribute access raises KeyError, as Workflows raises one.

Level: simulation of the documented semantics [D: Workflows syntax reference]; timing, quotas and
the real connector's polling are not modelled (the connector is a callable that returns or raises).
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from typing import Any

import yaml


class WorkflowError(Exception):
    """An error raised inside the workflow: carries a map like Workflows' error object."""

    def __init__(self, payload: dict):
        super().__init__(payload)
        self.payload = payload


class Unsupported(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        self.value = value


class _Continue(Exception):
    pass


class _Ns(dict):
    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError as exc:
            raise AttributeError(k) from exc


def _expr(text: Any, env: dict, ctx: "Harness") -> Any:
    if isinstance(text, dict):  # Workflows evaluates expressions at any depth of a map or list
        return {k: _expr(v, env, ctx) for k, v in text.items()}
    if isinstance(text, list):
        return [_expr(v, env, ctx) for v in text]
    if not (isinstance(text, str) and text.startswith("${") and text.endswith("}")):
        return text
    tree = ast.parse(text[2:-1], mode="eval")
    return _eval(tree.body, env, ctx)


def _eval(node, env, ctx):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if node.id in ("true", "false"):
            return node.id == "true"
        if node.id == "null":
            return None
        if node.id in ("default", "len"):
            return node.id
        raise Unsupported(f"unknown name {node.id}")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _eval(node.left, env, ctx) + _eval(node.right, env, ctx)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        a, b = _eval(node.left, env, ctx), _eval(node.comparators[0], env, ctx)
        op = node.ops[0]
        if isinstance(op, ast.Eq):
            return a == b
        if isinstance(op, ast.NotEq):
            return a != b
        if isinstance(op, ast.In):
            return a in b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.Lt):
            return a < b
    if isinstance(node, ast.BoolOp):
        vals = (_eval(v, env, ctx) for v in node.values)
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _eval(node.operand, env, ctx)
    if isinstance(node, ast.Attribute):
        base = node.value
        if isinstance(base, ast.Name) and base.id in ("sys", "text", "list", "http", "map"):
            return (base.id, node.attr)
        obj = _eval(base, env, ctx)
        return obj[node.attr] if isinstance(obj, dict) else getattr(obj, node.attr)
    if isinstance(node, ast.Subscript):
        return _eval(node.value, env, ctx)[_eval(node.slice, env, ctx)]
    if isinstance(node, ast.List):
        return [_eval(e, env, ctx) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {_eval(k, env, ctx): _eval(v, env, ctx) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.Call):
        fn = _eval(node.func, env, ctx)
        args = [_eval(a, env, ctx) for a in node.args]
        if fn == ("sys", "get_env"):
            return ctx.env[args[0]]
        if fn == ("text", "split"):
            return args[0].split(args[1])
        if fn == ("list", "concat"):
            return [*args[0], args[1]]
        if fn == ("map", "get"):
            cur = args[0]
            for k in args[1] if isinstance(args[1], list) else [args[1]]:
                if not isinstance(cur, dict) or k not in cur:
                    return None
                cur = cur[k]
            return cur
        if fn == "default":
            return args[1] if args[0] is None else args[0]
        if fn == "len":
            return len(args[0])
        raise Unsupported(f"function {fn}")
    raise Unsupported(ast.dump(node)[:80])


class Harness:
    def __init__(self, definition: str, connectors: dict[str, Callable[..., Any]], env: dict[str, str],
                 sleep: Callable[[float], None] = lambda s: None):
        self.doc = yaml.safe_load(definition)
        self.connectors, self.env, self.sleep = connectors, env, sleep
        self.trace: list[str] = []

    def run(self, args: Any = None, name: str = "main", by_name: bool = False) -> Any:
        sub = self.doc[name]
        env = {}
        params = sub.get("params") or []
        if params and by_name:
            missing = [x for x in params if x not in args]
            if missing:
                raise Unsupported(f"{name}: missing arguments {missing}")
            env.update({x: args[x] for x in params})
        elif params:
            env[params[0]] = args
        try:
            self._steps(sub["steps"], env)
        except _Return as r:
            return r.value
        return None

    def _steps(self, steps: list, env: dict) -> None:
        for item in steps:
            (name, body), = item.items()
            self.trace.append(name)
            self._step(body, env)

    def _step(self, body: dict, env: dict) -> None:
        if "assign" in body:
            for a in body["assign"]:
                (k, v), = a.items()
                env[k] = _expr(v, env, self)
        elif "for" in body:
            f = body["for"]
            for v in _expr(f["in"], env, self):
                env[f["value"]] = v
                try:
                    self._steps(f["steps"], env)
                except _Continue:
                    continue
        elif "try" in body:
            self._try(body, env)
        elif "call" in body:
            res = self._call(body, env)
            if "result" in body:
                env[body["result"]] = res
        elif "switch" in body:
            for case in body["switch"]:
                if _expr(case["condition"], env, self):
                    if "return" in case:
                        r = case["return"]
                        raise _Return(_expr(r, env, self))
                    if "assign" not in case or set(case) - {"condition", "assign", "next"}:
                        raise Unsupported(f"switch case {sorted(case)}")
                    self._step({"assign": case["assign"]}, env)
                    if case.get("next") == "continue":
                        raise _Continue()
                    if "next" in case:
                        raise Unsupported(f"next {case['next']}")
                    break
        elif "return" in body:
            r = body["return"]
            raise _Return(_expr(r, env, self))
        else:
            raise Unsupported(f"step {sorted(body)}")

    def _call(self, body: dict, env: dict) -> Any:
        target = body["call"]
        args = {k: _expr(v, env, self) for k, v in (body.get("args") or {}).items()}
        if target in self.doc:
            return self.run(args, target, by_name=True)
        if target not in self.connectors:
            raise Unsupported(f"call {target}")
        return self.connectors[target](**args)

    def _try(self, body: dict, env: dict) -> None:
        retry = body.get("retry") or {}
        attempts = 1 + int(retry.get("max_retries", 0))
        delay = float((retry.get("backoff") or {}).get("initial_delay", 0))
        for i in range(attempts):
            try:
                inner = body["try"]
                if "steps" in inner:
                    self._steps(inner["steps"], env)
                else:
                    self._step(inner, env)
                return
            except WorkflowError as e:
                last = e
                if i + 1 < attempts and self._retryable(retry.get("predicate"), e.payload):
                    self.trace.append(f"retry {i + 1}")
                    self.sleep(delay)
                    delay = min(delay * float(retry["backoff"].get("multiplier", 2)), float(retry["backoff"].get("max_delay", delay)))
                    continue
                break
        if "except" not in body:
            raise last
        env[body["except"]["as"]] = last.payload
        self._steps(body["except"]["steps"], env)

    def _retryable(self, predicate, payload: dict) -> bool:
        if predicate is None:
            return False
        if predicate == "${http.default_retry_predicate}":
            # [D] retries 429, 502, 503, 504, ConnectionError, TimeoutError
            return payload.get("code") in (429, 502, 503, 504) or \
                bool({"ConnectionError", "TimeoutError"} & set(payload.get("tags", [])))
        if isinstance(predicate, str) and predicate.startswith("${") and predicate[2:-1] in self.doc:
            return bool(self.run(payload, predicate[2:-1]))
        raise Unsupported(f"predicate {predicate}")
