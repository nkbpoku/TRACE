
"""ChatGPT conversation extraction and branch reconstruction."""

import hashlib
import json
from zipfile import ZipFile

MAX_JSON_SIZE = 128 * 1024 * 1024


def record_hash(record):
    data = json.dumps(
        record,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        data.encode("utf-8")
    ).hexdigest()


def reconstruct_selected_path(mapping, current_node):
    path = []
    visited = set()
    node_id = current_node

    while node_id is not None:
        if node_id in visited:
            raise ValueError("Cycle detected in selected path")

        if node_id not in mapping:
            raise ValueError("Missing node in selected path")

        visited.add(node_id)
        path.append(node_id)
        node_id = mapping[node_id].get("parent")

    return list(reversed(path))


def reconstruct_conversation(chat):
    conversation_id = chat.get("id") or chat.get("conversation_id")

    if not isinstance(conversation_id, str) or not conversation_id:
        raise ValueError("Missing or invalid conversation ID")

    mapping = chat.get("mapping")

    if not isinstance(mapping, dict):
        raise ValueError("Invalid conversation mapping")

    for node_id, node in mapping.items():
        if not isinstance(node, dict):
            raise ValueError(f"Invalid node: {node_id}")

        children = node.get("children", [])

        if not isinstance(children, list):
            raise ValueError(f"Invalid children: {node_id}")

        if any(not isinstance(c, str) for c in children):
            raise ValueError(f"Invalid child ID: {node_id}")

        parent = node.get("parent")

        if parent is not None and not isinstance(parent, str):
            raise ValueError(f"Invalid parent ID: {node_id}")

    current_node = chat.get("current_node")

    selected_path = reconstruct_selected_path(
        mapping, current_node
    )

    selected_nodes = set(selected_path)
    messages = []
    branches = []
    warnings = []

    for node_id, node in mapping.items():
        parent = node.get("parent")
        children = node.get("children", [])

        if parent is not None:
            if parent not in mapping:
                warnings.append(f"Missing parent: {node_id}")
            elif node_id not in mapping[parent].get("children", []):
                warnings.append(
                    f"Parent-child mismatch: {node_id}"
                )

        for child in children:
            if child not in mapping:
                warnings.append(f"Missing child: {child}")
            elif mapping[child].get("parent") != node_id:
                warnings.append(
                    f"Child-parent mismatch: {child}"
                )

        if len(children) != len(set(children)):
            warnings.append(f"Duplicate children: {node_id}")

        if len(children) > 1:
            branches.append({
                "parent_node": node_id,
                "child_count": len(children),
                "alternatives": children,
            })

        message = node.get("message")

        if message is None:
            continue

        if not isinstance(message, dict):
            raise ValueError(f"Invalid message: {node_id}")

        author = message.get("author") or {}
        content = message.get("content") or {}

        if not isinstance(author, dict):
            raise ValueError(f"Invalid author: {node_id}")

        if not isinstance(content, dict):
            raise ValueError(f"Invalid content: {node_id}")

        messages.append({
            "node_id": node_id,
            "message_id": message.get("id"),
            "role": author.get("role"),
            "content_type": content.get("content_type"),
            "content": content,
            "parent_id": parent,
            "children": children,
            "created_at": message.get("create_time"),
            "updated_at": message.get("update_time"),
            "selected": node_id in selected_nodes,
        })

    if current_node is None and mapping:
        warnings.append("No selected conversation node")

    return {
        "conversation_id": conversation_id,
        "title": chat.get("title"),
        "created_at": chat.get("create_time"),
        "updated_at": chat.get("update_time"),
        "record_sha256": record_hash(chat),
        "current_node": current_node,
        "node_count": len(mapping),
        "message_count": len(messages),
        "branch_count": len(branches),
        "branches": branches,
        "selected_path": selected_path,
        "messages": messages,
        "structural_warnings": warnings,
    }


def extract_conversations(path):
    supported = {
        "conversations.json",
        "Conversations/conversations.json",
    }

    with ZipFile(path, "r") as archive:
        candidates = [
            entry for entry in archive.infolist()
            if entry.filename in supported
        ]

        if len(candidates) != 1:
            raise ValueError(
                "Expected exactly one supported conversation file"
            )

        entry = candidates[0]

        if entry.file_size > MAX_JSON_SIZE:
            raise ValueError("Conversation JSON exceeds size limit")

        with archive.open(entry, "r") as source:
            data = source.read(MAX_JSON_SIZE + 1)

        if len(data) > MAX_JSON_SIZE:
            raise ValueError("Conversation JSON exceeds size limit")

        chats = json.loads(data.decode("utf-8"))

    if not isinstance(chats, list):
        raise ValueError("Expected a list of conversations")

    results = []
    seen = set()

    for chat in chats:
        if not isinstance(chat, dict):
            raise ValueError("Invalid conversation record")

        result = reconstruct_conversation(chat)
        conversation_id = result["conversation_id"]

        if conversation_id in seen:
            raise ValueError("Duplicate conversation ID")

        seen.add(conversation_id)
        results.append(result)

    return {
        "source_file": entry.filename,
        "conversation_count": len(results),
        "message_count": sum(
            chat["message_count"] for chat in results
        ),
        "branch_count": sum(
            chat["branch_count"] for chat in results
        ),
        "conversations": results,
    }
