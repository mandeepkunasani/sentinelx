import { io, Socket } from "socket.io-client";
import { API_ORIGIN } from "./backend";
import { useAuth, useLive } from "./store";

let socket: Socket | null = null;

export function connectLive() {
  const token = useAuth.getState().accessToken;
  if (!token || socket) return;
  socket = io(`${API_ORIGIN}/live`, { path: "/ws/socket.io", auth: { token }, transports: ["websocket", "polling"] });
  const live = useLive.getState();
  socket.on("connect", () => live.setConnected(true));
  socket.on("disconnect", () => live.setConnected(false));
  socket.on("connect_error", () => live.setConnected(false));
  for (const type of ["alert.created", "alert.updated", "incident.updated"]) {
    socket.on(type, (data) => useLive.getState().push({ type, data, at: Date.now() }));
  }
  socket.on("notification", (data) => {
    if (data.recipient_id === useAuth.getState().me?.id) {
      useLive.getState().setUnread(useLive.getState().unread + 1);
      useLive.getState().push({ type: "notification", data, at: Date.now() });
    }
  });
}

export function disconnectLive() {
  socket?.disconnect();
  socket = null;
  useLive.getState().setConnected(false);
}
