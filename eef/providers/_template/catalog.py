"""TODO: collector catalogue for <cloud>. Same fields as eef/providers/gcp/catalog.py."""

FIELDS = ("id", "title", "api", "permissions", "format", "checkpoints", "limitations", "cost", "sensitivity", "authorization", "fixture")

COLLECTORS: list[dict] = [
    # {"id": "inventory", "title": "...", "api": "...", "permissions": ["..."], "format": "JSON",
    #  "checkpoints": ["post_provision_inventory", "post_cleanup_audit"], "limitations": "...",
    #  "cost": "[P] ...", "sensitivity": "...", "authorization": "...", "fixture": "inventory.json"},
]
