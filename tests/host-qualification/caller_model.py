"""Synthetic owner prompt used to qualify real harness tool calls."""

import json
import time


PROMPT = "PW_SESSION_START"
START = {"request": {"mode": "start", "operation_id": "caller-launch", "peer": "reviewer"}}


def objects(value):
    if isinstance(value, str):
        try:
            decoded = json.loads(value.split("\nOutput:\n", 1)[-1])
        except ValueError:
            return
        if not isinstance(decoded, str):
            yield from objects(decoded)
    elif isinstance(value, list):
        for item in value:
            yield from objects(item)
    elif isinstance(value, dict):
        yield value
        for item in value.values():
            yield from objects(item)


def next_launch(outputs, receipt):
    if not outputs:
        return "peerwork_session", START
    if len(outputs) < 10 and any(
        item.get("next_action", {}).get("arguments") == START
        for item in objects(outputs[-1])
        if isinstance(item.get("next_action"), dict)
    ):
        time.sleep(1)
        return "peerwork_session", START
    receipt.touch()
    return None
