#!/usr/bin/env python3
"""Anime Survivors online server: accounts (friend codes), friends, profiles, rooms and a relay.

Pure Python 3.8+ standard library - nothing to install. Run:

    python3 server.py                 # listens on 0.0.0.0:8765
    python3 server.py --port 9000 --data ./data

Everyone's game connects to ws://<this machine's address>:<port>. See README.md for hosting.

Protocol (WebSocket):
  * Text frames carry JSON objects {"t": "<type>", ...}  (friends, profiles, rooms, invites).
  * Binary frames are game traffic inside a room. Client -> server: [target][payload], where target is a
    member slot (0-3) or 255 for everyone else. Server -> client: [sender slot][payload].
"""
import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MSG = 1 << 20            # 1 MB per message
MAX_ROOM = 4                 # players per room
CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I


# ---------------------------------------------------------------- storage

class Store:
    """Accounts on disk (one JSON file). Keyed by a secret token the game keeps; the friend code is public."""

    def __init__(self, folder):
        os.makedirs(folder, exist_ok=True)
        self.path = os.path.join(folder, "accounts.json")
        self.accounts = {}          # token -> account
        self.by_code = {}           # friend code -> token
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                self.accounts = json.load(f)
        for tok, a in self.accounts.items():
            self.by_code[a["code"]] = tok
        self._dirty = False

    def new_code(self):
        while True:
            c = "".join(secrets.choice(CODE_CHARS) for _ in range(4)) + "-" + "".join(secrets.choice(CODE_CHARS) for _ in range(4))
            if c not in self.by_code:
                return c

    def get_or_create(self, token):
        if token in self.accounts:
            return self.accounts[token]
        a = {"code": self.new_code(), "name": "Player", "profile": {}, "friends": [], "req_in": [], "req_out": [],
             "last_seen": time.time()}
        self.accounts[token] = a
        self.by_code[a["code"]] = token
        self.mark()
        return a

    def account_by_code(self, code):
        tok = self.by_code.get(code)
        return self.accounts.get(tok) if tok else None

    def mark(self):
        self._dirty = True

    def flush(self):
        if not self._dirty:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.accounts, f)
        os.replace(tmp, self.path)
        self._dirty = False


# ---------------------------------------------------------------- websocket (RFC 6455, server side)

class Conn:
    def __init__(self, reader, writer):
        self.r = reader
        self.w = writer
        self.closed = False
        self.account = None        # account dict once "hello" is done
        self.room = None           # Room
        self.slot = -1

    async def handshake(self):
        req = await self.r.readuntil(b"\r\n\r\n")
        lines = req.decode("latin-1").split("\r\n")
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if "sec-websocket-key" not in headers:
            body = b"Anime Survivors server is running.\n"
            self.w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            await self.w.drain()
            return False
        acc = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] + GUID).encode()).digest()).decode()
        self.w.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
        await self.w.drain()
        return True

    async def recv(self):
        """One whole message: ("text", str) / ("binary", bytes) / None when closed."""
        buf = bytearray()
        kind = None
        while True:
            h = await self.r.readexactly(2)
            fin = h[0] & 0x80
            op = h[0] & 0x0F
            masked = h[1] & 0x80
            n = h[1] & 0x7F
            if n == 126:
                n = struct.unpack(">H", await self.r.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", await self.r.readexactly(8))[0]
            if n > MAX_MSG:
                raise ConnectionError("message too big")
            mask = await self.r.readexactly(4) if masked else b"\0\0\0\0"
            data = bytearray(await self.r.readexactly(n))
            for i in range(n):
                data[i] ^= mask[i & 3]
            if op == 0x8:            # close
                return None
            if op == 0x9:            # ping -> pong
                await self._send_frame(0xA, bytes(data))
                continue
            if op == 0xA:            # pong
                continue
            if op in (0x1, 0x2):
                kind = "text" if op == 0x1 else "binary"
                buf = data
            elif op == 0x0:          # continuation
                buf += data
                if len(buf) > MAX_MSG:
                    raise ConnectionError("message too big")
            if fin:
                return (kind, buf.decode("utf-8")) if kind == "text" else (kind, bytes(buf))

    async def _send_frame(self, op, payload):
        if self.closed:
            return
        n = len(payload)
        if n < 126:
            head = struct.pack(">BB", 0x80 | op, n)
        elif n < 65536:
            head = struct.pack(">BBH", 0x80 | op, 126, n)
        else:
            head = struct.pack(">BBQ", 0x80 | op, 127, n)
        try:
            self.w.write(head + payload)
            await self.w.drain()
        except (ConnectionError, RuntimeError):
            self.closed = True

    async def send(self, obj):
        await self._send_frame(0x1, json.dumps(obj).encode())

    async def send_bin(self, data):
        await self._send_frame(0x2, data)


# ---------------------------------------------------------------- rooms

class Room:
    def __init__(self, code, host):
        self.code = code
        self.slots = [None] * MAX_ROOM      # Conn per slot; slot 0 = host
        self.slots[0] = host
        self.state = "lobby"               # lobby / playing
        self.host = 0                      # slot of the host (moves to the next player if the host leaves)
        self.created = time.time()

    def members(self):
        return [c for c in self.slots if c is not None]

    def info(self):
        return {"code": self.code, "state": self.state, "host": self.host, "players": [
            {"slot": i, "code": c.account["code"], "name": c.account["name"],
             "avatar": c.account["profile"].get("avatar", ""), "ready": getattr(c, "ready", False),
             "char": getattr(c, "char", ""), "meta": getattr(c, "meta", {})}
            for i, c in enumerate(self.slots) if c is not None]}


# ---------------------------------------------------------------- server

GIFT_ITEM_KEYS = ("crystals", "char", "copies", "chars", "fragments", "def_fragments")


class Server:
    def __init__(self, store, admin_key=""):
        self.store = store
        self.admin_key = admin_key      # gifts can only be sent with this (set ADMIN_KEY on the host)
        self.gifts = {}                 # gift id -> signed gift
        self.online = {}       # friend code -> Conn
        self.rooms = {}        # room code -> Room
        self.seen = set()      # codes that have signed in since the server started
        self.waiting = {}      # code -> set of codes that sent it a request before it signed in
        self.ghosts = {}       # code -> {name, avatar} remembered by friends' games, for players not seen yet

    # -- gifts: signed with the admin key so games can keep copies (a free host forgets its files)
    # and hand them back after a restart without anyone being able to make their own.
    @staticmethod
    def _norm(v):
        # games read every number back as a float (500 -> 500.0): sign whole numbers as ints
        if isinstance(v, float) and v.is_integer():
            return int(v)
        if isinstance(v, dict):
            return {k: Server._norm(x) for k, x in v.items()}
        if isinstance(v, list):
            return [Server._norm(x) for x in v]
        return v

    def gift_sig(self, g):
        body = json.dumps(self._norm({k: g.get(k) for k in ("id", "to", "items", "msg", "time", "expires")}), sort_keys=True)
        return hmac.new(self.admin_key.encode(), body.encode(), hashlib.sha256).hexdigest()

    def gift_ok(self, g):
        if not self.admin_key or not isinstance(g, dict) or not isinstance(g.get("sig"), str):
            return False
        if float(g.get("expires", 0)) < time.time():
            return False
        return hmac.compare_digest(self.gift_sig(g), g["sig"])

    def gifts_for(self, code):
        return [g for g in self.gifts.values()
                if g["expires"] >= time.time() and (g["to"] == "all" or code in g["to"])]

    async def push_gifts(self, conn, also_sent=False):
        a = conn.account
        out = self.gifts_for(a["code"])
        if also_sent:   # the admin's game keeps every gift (so it can restore them all)
            out = [g for g in self.gifts.values() if g["expires"] >= time.time()]
        await conn.send({"t": "gifts", "gifts": out})

    # -- helpers
    def friend_entry(self, code):
        a = self.store.account_by_code(code)
        if a is None:
            g = self.ghosts.get(code)
            if g is None:
                return None
            return {"code": code, "name": g["name"], "avatar": g["avatar"], "title": "", "online": False,
                    "in_room": "", "last_seen": 0}
        c = self.online.get(code)
        return {"code": code, "name": a["name"], "avatar": a["profile"].get("avatar", ""),
                "title": a["profile"].get("title", ""), "online": c is not None,
                "activity": getattr(c, "activity", "") if c else "",
                "in_room": c.room.code if (c and c.room) else "", "last_seen": a.get("last_seen", 0)}

    def restore(self, a, m):
        """Merge in the friends and sent requests the player's game remembers."""
        me = a["code"]
        self.seen.add(me)
        for f in m.get("friends", []) or []:
            if isinstance(f, dict):
                code = str(f.get("code", "")).upper()
                if len(code) == 9 and code not in self.ghosts:
                    self.ghosts[code] = {"name": str(f.get("name", "Player"))[:16], "avatar": str(f.get("avatar", ""))[:40]}
            else:
                code = str(f).upper()
            if code == me or len(code) != 9:
                continue
            other = self.store.account_by_code(code)
            if other is not None and code in self.seen and me not in other["friends"]:
                continue        # they've signed in since the restart and don't list you: they removed you
            if code not in a["friends"]:
                a["friends"].append(code)
            if other is not None and me not in other["friends"] and code not in self.seen:
                other["friends"].append(me)
        for code in m.get("outgoing", []) or []:
            code = str(code).upper()
            if code == me or len(code) != 9 or code in a["friends"]:
                continue
            if code not in a["req_out"]:
                a["req_out"].append(code)
            other = self.store.account_by_code(code)
            if other is not None:
                if me not in other["req_in"]:
                    other["req_in"].append(me)
            else:
                self.waiting.setdefault(code, set()).add(me)
        for code in self.waiting.pop(me, set()):
            if code not in a["req_in"] and code not in a["friends"]:
                a["req_in"].append(code)
        self.store.mark()

    def mutual(self, a, code):
        other = self.store.account_by_code(code)
        if other is None:
            return code in self.ghosts      # not signed in since the restart: keep them, shown offline
        return a["code"] in other["friends"] or code not in self.seen

    async def push_friends(self, conn):
        a = conn.account
        a["friends"] = [c for c in a["friends"] if self.mutual(a, c)]
        await conn.send({"t": "friends",
                         "friends": [e for e in (self.friend_entry(c) for c in a["friends"]) if e],
                         "incoming": [e for e in (self.friend_entry(c) for c in a["req_in"]) if e],
                         "outgoing": [e for e in (self.friend_entry(c) for c in a["req_out"]) if e]})

    async def merge_accounts(self, keep, dup):
        """A player lost their game data and came back as a new account (dup): give that player's game
        their old friend code (keep) back, with the old friends plus anyone they've added since."""
        if len(keep) != 9 or len(dup) != 9 or keep == dup:
            return "Type both friend codes (like ABCD-1234)."
        tok_new = self.store.by_code.get(dup)
        if tok_new is None:
            return "No account has the code %s (they need to be online once since the server restarted)." % dup
        a_new = self.store.accounts[tok_new]
        a_old = self.store.account_by_code(keep)
        friends = set(a_new["friends"])
        req_in, req_out = set(a_new["req_in"]), set(a_new["req_out"])
        if a_old is not None:
            friends |= set(a_old["friends"])
            req_in |= set(a_old["req_in"])
            req_out |= set(a_old["req_out"])
            tok_old = self.store.by_code[keep]
            if tok_old != tok_new:
                del self.store.accounts[tok_old]
        # anyone who still lists the old code is a friend too
        for a in self.store.accounts.values():
            if keep in a["friends"]:
                friends.add(a["code"])
        a_new["code"] = keep
        if a_old is not None:
            a_new["name"] = a_new.get("name") or a_old.get("name", "Player")
        friends.discard(keep); friends.discard(dup)
        a_new["friends"] = sorted(friends)
        a_new["req_in"] = sorted(req_in - friends - {keep, dup})
        a_new["req_out"] = sorted(req_out - friends - {keep, dup})
        self.store.by_code.pop(dup, None)
        self.store.by_code[keep] = tok_new
        # everyone else: the duplicate's code becomes the old one
        for a in self.store.accounts.values():
            if a is a_new:
                continue
            for key in ("friends", "req_in", "req_out"):
                lst = [keep if c == dup else c for c in a[key]]
                a[key] = list(dict.fromkeys(lst))
            if a["code"] in friends and keep not in a["friends"]:
                a["friends"].append(keep)
        self.ghosts.pop(keep, None)
        self.seen.add(keep)
        self.store.mark()
        # the player reconnects and picks up the old code; their friends refresh
        c = self.online.pop(dup, None)
        if c is not None:
            await c.send({"t": "reconnect", "msg": "Your old account (%s) was restored!" % keep})
            c.closed = True
        for code in a_new["friends"]:
            fc = self.online.get(code)
            if fc:
                await self.push_friends(fc)
        return "Merged: %s now has the code %s again, with %d friends." % (a_new.get("name", "Player"), keep, len(a_new["friends"]))

    async def notify_friends(self, account):
        """Tell this account's online friends to refresh (presence or name changed)."""
        for code in account["friends"]:
            c = self.online.get(code)
            if c:
                await self.push_friends(c)

    def new_room_code(self):
        while True:
            c = "".join(secrets.choice(CODE_CHARS) for _ in range(5))
            if c not in self.rooms:
                return c

    async def room_broadcast(self, room):
        info = room.info()
        for c in room.members():
            await c.send({"t": "room", "room": info, "slot": c.slot})

    async def leave_room(self, conn):
        room = conn.room
        if room is None:
            return
        room.slots[conn.slot] = None
        conn.room = None
        conn.slot = -1
        if not room.members():
            del self.rooms[room.code]
        else:
            if room.slots[room.host] is None:
                # the host left: the next player takes over
                room.host = min(i for i, c in enumerate(room.slots) if c is not None)
            if room.state == "playing" and len(room.members()) == 0:
                room.state = "lobby"
            await self.room_broadcast(room)
        await self.notify_friends(conn.account)

    # -- messages
    async def handle(self, conn, m):
        t = m.get("t")
        a = conn.account
        if t == "hello":
            token = str(m.get("token", ""))
            if len(token) < 16:
                await conn.send({"t": "error", "msg": "bad token"})
                return
            want = str(m.get("code", "")).upper()
            if token not in self.store.accounts and len(want) == 9 and want not in self.store.by_code:
                # the server forgot this player (a free host wipes its files when it sleeps):
                # give them back the friend code their game remembers
                self.store.accounts[token] = {"code": want, "name": "Player", "profile": {}, "friends": [],
                                              "req_in": [], "req_out": [], "last_seen": time.time()}
                self.store.by_code[want] = token
            conn.account = a = self.store.get_or_create(token)
            self.restore(a, m)
            old = self.online.get(a["code"])
            if old and old is not conn:
                await old.send({"t": "error", "msg": "Signed in somewhere else."})
                old.closed = True
            self.online[a["code"]] = conn
            if m.get("name"):
                a["name"] = str(m["name"])[:16]
            if isinstance(m.get("profile"), dict):
                a["profile"] = m["profile"]
            a["last_seen"] = time.time()
            self.store.mark()
            for g in m.get("gifts", []) or []:
                if self.gift_ok(g) and g["id"] not in self.gifts:
                    self.gifts[g["id"]] = g
            conn.is_admin = bool(self.admin_key) and hmac.compare_digest(str(m.get("admin_key", "")), self.admin_key)
            conn.activity = str(m.get("activity", "Main menu"))[:60]
            await conn.send({"t": "welcome", "code": a["code"], "admin": conn.is_admin})
            await self.push_gifts(conn, conn.is_admin)
            await self.push_friends(conn)
            await self.notify_friends(a)
            return
        if a is None:
            await conn.send({"t": "error", "msg": "say hello first"})
            return
        if t == "profile":
            if isinstance(m.get("profile"), dict):
                a["profile"] = m["profile"]
            if m.get("name"):
                a["name"] = str(m["name"])[:16]
            self.store.mark()
            await self.notify_friends(a)
        elif t == "friend_add":
            code = str(m.get("code", "")).upper().strip()
            other = self.store.account_by_code(code)
            if other is None:
                # not signed in since the server last started: keep the request until they show up
                if len(code) != 9 or code[4] != "-" or any(ch not in CODE_CHARS for ch in code.replace("-", "")):
                    await conn.send({"t": "notice", "msg": "Friend codes look like ABCD-EFGH."})
                    return
                if code not in a["req_out"]:
                    a["req_out"].append(code)
                self.waiting.setdefault(code, set()).add(a["code"])
                self.ghosts.setdefault(code, {"name": code, "avatar": ""})
                self.store.mark()
                await conn.send({"t": "notice", "msg": "Request sent - they'll get it next time they're online."})
                await self.push_friends(conn)
                return
            if code == a["code"]:
                await conn.send({"t": "notice", "msg": "That's your own code."})
                return
            if code in a["friends"]:
                await conn.send({"t": "notice", "msg": "You're already friends."})
                return
            if code in a["req_in"]:          # they already asked you: accept straight away
                await self.handle(conn, {"t": "friend_accept", "code": code})
                return
            if code not in a["req_out"]:
                a["req_out"].append(code)
                other["req_in"].append(a["code"])
                self.store.mark()
            await conn.send({"t": "notice", "msg": "Friend request sent to %s." % other["name"]})
            await self.push_friends(conn)
            oc = self.online.get(code)
            if oc:
                await oc.send({"t": "friend_request", "from": self.friend_entry(a["code"])})
                await self.push_friends(oc)
        elif t in ("friend_accept", "friend_decline", "friend_remove"):
            code = str(m.get("code", "")).upper().strip()
            other = self.store.account_by_code(code)
            if other is None:
                for lst in (a["req_in"], a["req_out"], a["friends"]):
                    if code in lst:
                        lst.remove(code)
                self.waiting.get(code, set()).discard(a["code"])
                self.store.mark()
                await self.push_friends(conn)
                return
            for lst, val in ((a["req_in"], code), (a["req_out"], code), (other["req_in"], a["code"]), (other["req_out"], a["code"])):
                if val in lst:
                    lst.remove(val)
            if t == "friend_accept":
                if code not in a["friends"]:
                    a["friends"].append(code)
                if a["code"] not in other["friends"]:
                    other["friends"].append(a["code"])
            elif t == "friend_remove":
                if code in a["friends"]:
                    a["friends"].remove(code)
                if a["code"] in other["friends"]:
                    other["friends"].remove(a["code"])
            self.store.mark()
            await self.push_friends(conn)
            oc = self.online.get(code)
            if oc:
                await self.push_friends(oc)
        elif t == "friends":
            await self.push_friends(conn)
        elif t == "profile_get":
            code = str(m.get("code", "")).upper().strip()
            other = self.store.account_by_code(code)
            if other is None and code in a["friends"]:
                await conn.send({"t": "notice", "msg": "They haven't been online since the server last woke up."})
                return
            in_room = conn.room is not None and any(c.account["code"] == code for c in conn.room.members())
            if other is None or (code not in a["friends"] and code != a["code"] and not in_room):
                await conn.send({"t": "notice", "msg": "You can only view profiles of friends and people in your room."})
                return
            e = self.friend_entry(code)
            await conn.send({"t": "profile", "code": code, "name": other["name"], "profile": other["profile"],
                             "online": e["online"], "last_seen": e["last_seen"]})
        elif t == "room_create":
            await self.leave_room(conn)
            room = Room(self.new_room_code(), conn)
            self.rooms[room.code] = room
            conn.room = room
            conn.slot = 0
            conn.ready = False
            conn.char = ""
            conn.meta = {}
            await self.room_broadcast(room)
            await self.notify_friends(a)
        elif t == "room_join":
            code = str(m.get("code", "")).upper().strip()
            room = self.rooms.get(code)
            if room is None:
                await conn.send({"t": "notice", "msg": "No room with code %s." % code})
                return
            if room.state != "lobby":
                await conn.send({"t": "notice", "msg": "That run has already started."})
                return
            if conn.room is room:
                return
            free = [i for i, c in enumerate(room.slots) if c is None]
            if not free:
                await conn.send({"t": "notice", "msg": "That room is full (4 players)."})
                return
            await self.leave_room(conn)
            conn.room = room
            conn.slot = free[0]
            conn.ready = False
            conn.char = ""
            conn.meta = {}
            room.slots[conn.slot] = conn
            await self.room_broadcast(room)
            await self.notify_friends(a)
        elif t == "room_leave":
            await self.leave_room(conn)
            await conn.send({"t": "room_left"})
        elif t == "room_set":
            # a player's lobby state: character picked, ready
            if conn.room:
                if "char" in m:
                    conn.char = str(m["char"])[:40]
                if "ready" in m:
                    conn.ready = bool(m["ready"])
                if isinstance(m.get("meta"), dict) and len(json.dumps(m["meta"])) < 2000:
                    conn.meta = m["meta"]
                await self.room_broadcast(conn.room)
        elif t == "room_state":
            # host only: lobby / playing
            if conn.room and conn.slot == conn.room.host:
                conn.room.state = "playing" if m.get("state") == "playing" else "lobby"
                await self.room_broadcast(conn.room)
        elif t == "room_msg":
            # small JSON message to the room (start signal, chat, ...); "to": slot or -1 for everyone else
            if conn.room:
                out = {"t": "room_msg", "from": conn.slot, "data": m.get("data")}
                to = int(m.get("to", -1))
                for c in conn.room.members():
                    if c is not conn and (to < 0 or c.slot == to):
                        await c.send(out)
        elif t == "invite":
            code = str(m.get("code", "")).upper().strip()
            if conn.room is None or code not in a["friends"]:
                return
            oc = self.online.get(code)
            if oc is None:
                await conn.send({"t": "notice", "msg": "They're offline."})
                return
            await oc.send({"t": "invite", "from": self.friend_entry(a["code"]), "room": conn.room.code})
            await conn.send({"t": "notice", "msg": "Invite sent."})
        elif t == "ping":
            await conn.send({"t": "pong", "time": m.get("time")})
        elif t == "status":
            conn.activity = str(m.get("activity", ""))[:60]
            await self.notify_friends(a)
        elif t == "admin_login":
            conn.is_admin = bool(self.admin_key) and hmac.compare_digest(str(m.get("key", "")), self.admin_key)
            await conn.send({"t": "admin", "ok": conn.is_admin,
                             "msg": "Admin on." if conn.is_admin else ("Wrong admin password." if self.admin_key else "This server has no ADMIN_KEY set.")})
            if conn.is_admin:
                await self.push_gifts(conn, True)
        elif t == "admin_merge":
            if not getattr(conn, "is_admin", False):
                await conn.send({"t": "notice", "msg": "Only the admin can merge accounts."})
                return
            await conn.send({"t": "notice", "msg": await self.merge_accounts(str(m.get("keep", "")).upper().strip(), str(m.get("from", "")).upper().strip())})
        elif t == "gift_send":
            if not getattr(conn, "is_admin", False):
                await conn.send({"t": "notice", "msg": "Only the admin can send gifts."})
                return
            items = m.get("items", {})
            if not isinstance(items, dict):
                return
            items = {k: items[k] for k in GIFT_ITEM_KEYS if k in items}
            if "chars" in items:
                ch = items["chars"]
                items["chars"] = {str(k)[:40]: max(1, min(60, int(v))) for k, v in list(ch.items())[:40]} if isinstance(ch, dict) else {}
            to = m.get("to", "all")
            if to != "all":
                to = sorted({str(c).upper().strip() for c in (to or []) if len(str(c).strip()) == 9})
                if not to:
                    await conn.send({"t": "notice", "msg": "Pick at least one player."})
                    return
            days = max(1, min(365, int(m.get("days", 30))))
            g = {"id": secrets.token_hex(8), "to": to, "items": items, "msg": str(m.get("msg", ""))[:200],
                 "time": int(time.time()), "expires": int(time.time() + days * 86400)}
            g["sig"] = self.gift_sig(g)
            self.gifts[g["id"]] = g
            n = 0
            for code, c in list(self.online.items()):
                if to == "all" or code in to or getattr(c, "is_admin", False):
                    await self.push_gifts(c, getattr(c, "is_admin", False))
                    if to == "all" or code in to:
                        n += 1
            await conn.send({"t": "notice", "msg": "Gift sent! (%d online now; everyone else gets it when they log in)" % n})

    async def relay(self, conn, data):
        room = conn.room
        if room is None or len(data) < 1:
            return
        target = data[0]
        out = bytes([conn.slot]) + data[1:]
        for c in room.members():
            if c is conn:
                continue
            if target == 255 or c.slot == target:
                await c.send_bin(out)

    async def client(self, reader, writer):
        conn = Conn(reader, writer)
        try:
            if not await conn.handshake():
                writer.close()
                return
            while not conn.closed:
                msg = await conn.recv()
                if msg is None:
                    break
                kind, data = msg
                if kind == "text":
                    try:
                        m = json.loads(data)
                    except ValueError:
                        continue
                    if isinstance(m, dict):
                        await self.handle(conn, m)
                else:
                    await self.relay(conn, data)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError, OSError):
            pass
        finally:
            conn.closed = True
            if conn.account:
                await self.leave_room(conn)
                code = conn.account["code"]
                if self.online.get(code) is conn:
                    del self.online[code]
                conn.account["last_seen"] = time.time()
                self.store.mark()
                await self.notify_friends(conn.account)
            try:
                writer.close()
            except Exception:
                pass

    async def saver(self):
        while True:
            await asyncio.sleep(5)
            self.store.flush()


async def main():
    ap = argparse.ArgumentParser(description="Anime Survivors online server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8765)))   # hosts like Render set PORT
    ap.add_argument("--admin-key", default=os.environ.get("ADMIN_KEY", ""), help="password for sending gifts (or set ADMIN_KEY)")
    ap.add_argument("--data", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
    args = ap.parse_args()
    srv = Server(Store(args.data), args.admin_key)
    server = await asyncio.start_server(srv.client, args.host, args.port, limit=MAX_MSG + 1024)
    asyncio.ensure_future(srv.saver())
    print("Anime Survivors server listening on %s:%d (data in %s)%s" % (args.host, args.port, args.data,
          "" if args.admin_key else "  [no ADMIN_KEY: gifts off]"), flush=True)
    try:
        async with server:
            await server.serve_forever()
    finally:
        srv.store.flush()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
