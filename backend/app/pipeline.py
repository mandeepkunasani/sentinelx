"""Topic -> consumer group -> handler wiring. The single place that defines the event flow."""
from app.bus import T, Bus

GROUPS = {
    "event-processing": [(T.RAW, "app.services.processing:handle_raw")],
    "detection": [(T.NORMALIZED, "app.services.detection:handle_normalized")],
    "network-telemetry": [(T.NETWORK, "app.services.detection:handle_network_telemetry")],
    "ueba": [(T.AUTH, "app.services.ueba:handle_auth")],
    "alerts": [(T.SUSPICIOUS, "app.services.alerts:handle_suspicious")],
    "notifications": [(T.ALERTS, "app.services.notifications:handle_alert"),
                      (T.INCIDENTS, "app.services.notifications:handle_incident")],
}


def resolve(path: str):
    import importlib
    mod, fn = path.split(":")
    return getattr(importlib.import_module(mod), fn)


def register_handlers(bus: Bus) -> None:
    for group, subs in GROUPS.items():
        for topic, path in subs:
            bus.subscribe(topic, group, resolve(path))
