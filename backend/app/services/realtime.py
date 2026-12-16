"""Socket.IO server (namespace /live, one room per organization) and a write-only emitter
any process (API, workers) can use through Redis."""
import logging
from functools import lru_cache

import socketio

from app.core.config import get_settings

log = logging.getLogger("sentinelx.realtime")
NAMESPACE = "/live"


@lru_cache
def _emitter():
    return socketio.RedisManager(get_settings().redis_url, write_only=True)


def emit(org_id: str, event: str, data: dict) -> None:
    if get_settings().env == "test":
        return
    try:
        _emitter().emit(event, data, room=str(org_id), namespace=NAMESPACE)
    except Exception:
        log.warning("realtime emit failed (%s); UI will catch up on next poll", event)


def create_socket_server() -> socketio.AsyncServer:
    s = get_settings()
    sio = socketio.AsyncServer(async_mode="asgi", cors_allowed_origins=s.cors_origins,
                               client_manager=socketio.AsyncRedisManager(s.redis_url))

    @sio.on("connect", namespace=NAMESPACE)
    async def connect(sid, environ, auth):
        from app.core.security import decode_token
        token = (auth or {}).get("token")
        try:
            data = decode_token(token, "access")
        except Exception:
            raise socketio.exceptions.ConnectionRefusedError("unauthorized")
        await sio.enter_room(sid, data["org"], namespace=NAMESPACE)
        await sio.save_session(sid, {"user": data["sub"], "org": data["org"]}, namespace=NAMESPACE)

    return sio
