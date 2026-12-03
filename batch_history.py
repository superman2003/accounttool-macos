"""Persist batch membership and each account's latest outcome."""

from datetime import datetime
from pathlib import Path

from protocol_common import OperationError, load_json, save_json, timestamp
from success_records import normalize_result_line


def batch_counts(rows):
    success = sum(row["status"] == "success" for row in rows)
    pending = sum(row["status"] == "pending" for row in rows)
    running = sum(row["status"] == "running" for row in rows)
    cooldown = sum(row["status"] == "cooldown" for row in rows)
    return {
        "total": len(rows), "success": success, "pending": pending, "running": running,
        "failed": len(rows) - success - pending - running - cooldown, "cooldown": cooldown,
    }


class BatchHistory:
    def __init__(self, root):
        self.root = Path(root)
        self.directory = self.root / "batches"

    def create(self, tasks, states):
        now = datetime.now().astimezone()
        batch = {
            "id": now.strftime("%Y%m%d-%H%M%S-%f"),
            "name": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "created_at": now.isoformat(), "rows": [],
        }
        return self.save(batch, tasks, states)

    def save(self, batch, tasks, states):
        results_path = self.root / "success.txt"
        results = results_path.read_text(encoding="utf-8-sig").splitlines() if results_path.exists() else []
        rows = []
        for task, state in zip(tasks, states, strict=True):
            target = task["target"]["email"]
            result = state.get("result")
            if state["status"] == "success" and not result:
                result = next((line for line in reversed(results) if line.startswith(target + "-")), None)
            rows.append({
                "account": task["account"]["email"], "target": target,
                "status": state["status"], "detail": state["detail"],
                "result": normalize_result_line(result, target) if state["status"] == "success" else None,
            })
        replacements = {row["account"]: row for row in rows}
        previous_accounts = {row["account"] for row in batch["rows"]}
        merged = [replacements.get(row["account"], row) for row in batch["rows"]]
        merged.extend(row for row in rows if row["account"] not in previous_accounts)
        saved = {**batch, "rows": merged, "counts": batch_counts(merged), "updated_at": timestamp()}
        save_json(self.directory / (batch["id"] + ".json"), saved)
        return saved

    def batches(self):
        batches = []
        for path in sorted(self.directory.glob("*.json"), reverse=True):
            try:
                batch = load_json(path)
                valid = isinstance(batch, dict) and batch.get("id") == path.stem and isinstance(batch.get("name"), str)
                rows = batch.get("rows") if valid else None
                if not isinstance(rows, list) or any(
                    not isinstance(row, dict) or not all(isinstance(row.get(key), str) for key in ("account", "target", "status", "detail"))
                    or row.get("result") is not None and not isinstance(row["result"], str)
                    for row in rows
                ):
                    raise ValueError("invalid batch structure")
            except (ValueError, OSError) as error:
                raise OperationError(f"批次记录 {path.name} 读取失败。", "failed") from error
            for row in rows:
                if row.get("result"):
                    row["result"] = normalize_result_line(row["result"], row["target"])
            batch["counts"] = batch_counts(rows)
            batches.append(batch)
        return batches
