"""Optional paid comparison. Both arms require provider-reported token counts."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks.bench_live_llm import (ACTPError, call_chat_llm, extraction_cases,
                                      extraction_messages, parse_extraction, tiered_q_extract)


def compare():
    model = os.environ["ACTP_LLM_MODEL"]
    schema, docs = extraction_cases()
    rows = []
    for index, (name, text, expected) in enumerate(docs):
        for arm in (("full", "tiered") if index % 2 == 0 else ("tiered", "full")):
            metrics = dict(prompt_tokens=0, completion_tokens=0, total_tokens=0, ms=0)

            def extract(window, fields):
                raw, usage, elapsed = call_chat_llm(os.environ["ACTP_LLM_URL"], model,
                    os.environ["ACTP_LLM_API_KEY"], extraction_messages(window, fields), max_tokens=512)
                for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    metrics[key] = int(usage[key])
                if metrics["prompt_tokens"] <= 0 or metrics["total_tokens"] < metrics["prompt_tokens"]:
                    raise ValueError("Incomplete provider usage")
                metrics["ms"] = round(elapsed)
                return parse_extraction(raw, fields), metrics["prompt_tokens"]

            try:
                if arm == "tiered":
                    value, _ = tiered_q_extract(text, schema, q_llm_fn=extract)
                else:
                    value, _ = extract(text, schema)
                    if any(value[k] not in allowed for k, allowed in schema.items()):
                        raise ACTPError("Q_EXTRACT_VIOLATION", "Out-of-domain response")
                outcome = "exact" if value == expected else "incorrect"
            except ACTPError as exc:
                if exc.code != "Q_EXTRACT_VIOLATION":
                    raise
                outcome = "rejected"
            rows.append({"id": name, "arm": arm, "outcome": outcome, **metrics})
            print(name, arm, outcome, metrics["total_tokens"], file=sys.stderr, flush=True)
    return {"model": model, "results": rows}


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
