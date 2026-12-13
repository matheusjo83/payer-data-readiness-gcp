"""GCP diagram style pack (eef.core.diagram). Colours follow Google Cloud's public brand palette.

Icons: slots are named after the official Google Cloud icon set (category -> product icon name).
The icon files are not bundled: their licence terms were not reviewed in A-14 (ADR 0015 §5).
A later step may embed them after that review; the slot names make it mechanical.
"""

STYLE = {
    "provider_label": "Google Cloud",
    "accent": "#1a73e8",
    "node_fill": "#e8f0fe",
    "node_stroke": "#1a73e8",
    "boundary_stroke": "#5f6368",
    "icon_note": "Google Cloud icon slots named per resource; official icons not embedded (licence review pending)",
    "icons": {
        "project_or_account": "Project", "database": "Cloud SQL", "object_store": "Cloud Storage",
        "document_store": "Firestore", "container_service": "Cloud Run", "batch_job": "Cloud Run",
        "workflow": "Workflows", "container_registry": "Artifact Registry", "virtual_machine": "Compute Engine",
        "identity": "Identity and Access Management", "access_policy": "Identity and Access Management",
        "budget": "Billing", "network": "Virtual Private Cloud", "secret": "Secret Manager",
        "monitoring": "Cloud Monitoring", "logging": "Cloud Logging",
    },
}
