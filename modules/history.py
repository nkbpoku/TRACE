def identify_branches(history):
    """Identify alternative conversation branches."""
    messages = history["messages"]
    branches = []

    for message_id, message in messages.items():
        children = [
            {
                "id": child_id,
                "role": messages[child_id].get("role"),
                "content": messages[child_id].get("content")
            }
            for child_id in message.get("childrenIds", [])
            if child_id in messages
        ]

        if len(children) > 1:
            branches.append({
                "parent_id": message_id,
                "parent_role": message.get("role"),
                "branch_count": len(children),
                "alternatives": children
            })

    return {
        "total_nodes": len(messages),
        "current_id": history["current_id"],
        "branch_points": len(branches),
        "branches": branches
    }


def compare_message_sources(chat_id, records, history):
    """Compare structured messages against embedded history."""
    import json

    embedded = history["messages"]
    results = []
    observed = set()

    for record in records:
        message_id = record["id"]
        prefix = chat_id + "-"

        if message_id.startswith(prefix):
            message_id = message_id[len(prefix):]

        observed.add(message_id)
        node = embedded.get(message_id)

        if node is None:
            status = "SQL_ONLY"
        else:
            content = record["content"]

            try:
                content = json.loads(content)
            except (ValueError, TypeError):
                pass

            status = "MATCH" if (
                content == node.get("content")
                and record["role"] == node.get("role")
                and record["parent_id"] == node.get("parentId")
            ) else "MISMATCH"

        results.append({
            "message_id": message_id,
            "status": status
        })

    for message_id in embedded:
        if message_id not in observed:
            results.append({
                "message_id": message_id,
                "status": "JSON_ONLY"
            })

    return results
