// Voice rooms: signaling only. Audio/video travel peer-to-peer (WebRTC); the server just introduces
// the people in a voice channel to each other and relays their connection messages.
export const MAX_PEERS = 8;
const MAX_SIGNAL_BYTES = 20000;

export function createVoiceHub({ getChannel, isMember, onOccupancy, newId }) {
  const rooms = new Map(); // channelId -> Map(peerId -> { ws, uid, muted })
  const send = (ws, obj) => { try { if (ws.readyState === 1) ws.send(JSON.stringify(obj)); } catch {} };
  const occupants = channelId => [...new Set([...(rooms.get(channelId)?.values() || [])].map(p => p.uid))];

  function leave(ws) {
    const info = ws.voice; if (!info) return;
    ws.voice = null;
    const room = rooms.get(info.channelId); if (!room) return;
    room.delete(info.peerId);
    for (const p of room.values()) send(p.ws, { type: 'voice_peer_left', channelId: info.channelId, peerId: info.peerId });
    if (!room.size) rooms.delete(info.channelId);
    onOccupancy(info.channelId);
  }
  function join(ws, uid, channelId) {
    leave(ws);
    const ch = getChannel(String(channelId || ''));
    if (!ch || ch.kind !== 'voice' || !isMember(uid, ch.group_id)) return send(ws, { type: 'voice_error', error: 'That voice channel is not available.' });
    let room = rooms.get(ch.id); if (!room) { room = new Map(); rooms.set(ch.id, room); }
    if (room.size >= MAX_PEERS) return send(ws, { type: 'voice_error', error: `This voice channel is full (${MAX_PEERS} people).` });
    const peerId = newId();
    const peers = [...room.entries()].map(([id, p]) => ({ peerId: id, userId: p.uid, muted: p.muted }));
    room.set(peerId, { ws, uid, muted: false });
    ws.voice = { channelId: ch.id, peerId, uid, n: 0, t0: Date.now() };
    send(ws, { type: 'voice_peers', channelId: ch.id, self: peerId, peers });
    for (const [id, p] of room) if (id !== peerId) send(p.ws, { type: 'voice_peer_joined', channelId: ch.id, peerId, userId: uid, muted: false });
    onOccupancy(ch.id);
  }
  function signal(ws, msg) {
    const info = ws.voice; if (!info) return;
    const now = Date.now(); if (now - info.t0 > 10000) { info.t0 = now; info.n = 0; }
    if (++info.n > 300) return;
    const target = rooms.get(info.channelId)?.get(String(msg.to || '')); if (!target) return;
    const data = msg.data; if (!data || typeof data !== 'object') return;
    let size = 0; try { size = JSON.stringify(data).length; } catch { return; }
    if (size > MAX_SIGNAL_BYTES) return;
    send(target.ws, { type: 'voice_signal', from: info.peerId, userId: info.uid, data });
  }
  function meta(ws, msg) {
    const info = ws.voice; if (!info) return;
    const room = rooms.get(info.channelId); const me = room?.get(info.peerId); if (!me) return;
    me.muted = !!msg.muted;
    for (const [id, p] of room) if (id !== info.peerId) send(p.ws, { type: 'voice_meta', channelId: info.channelId, peerId: info.peerId, muted: me.muted });
  }
  function closeRoom(channelId, reason) {
    const room = rooms.get(channelId); if (!room) return;
    rooms.delete(channelId);
    for (const p of room.values()) { p.ws.voice = null; send(p.ws, { type: 'voice_closed', channelId, reason }); }
    onOccupancy(channelId);
  }
  // A person left (or was removed from) a group: drop them from that group's voice rooms.
  function evict(uid, groupId) {
    for (const [channelId, room] of [...rooms]) {
      const ch = getChannel(channelId); if (!ch || ch.group_id !== groupId) continue;
      for (const [peerId, p] of [...room]) if (p.uid === uid) { const ws = p.ws; leave(ws); send(ws, { type: 'voice_closed', channelId, reason: 'You left the group.' }); }
    }
  }
  return { join, leave, signal, meta, closeRoom, evict, occupants, rooms };
}
