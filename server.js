const http = require("http");
const net = require("net");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// ضد کرش برای خطاهای کنترل‌نشده سطح فرآیند
process.on("uncaughtException", (err) => {
  console.error("[UncaughtException]", err && err.message ? err.message : err);
});

process.on("unhandledRejection", (reason) => {
  console.error("[UnhandledRejection]", reason);
});

const HTTP_PORT = Number(process.env.PORT) || 8080;
const TCP_PORT = Number(process.env.TCP_PORT) || 9443;
const DATA_DIR = fs.existsSync("/data") ? "/data" : __dirname;
const STATE_FILE = path.join(DATA_DIR, "nexus_state.json");
const UPSTREAM_HOST = "www.hcaptcha.com";
const SCANNER_RE = /(masscan|zgrab|censys|shodan|nuclei|sqlmap|nikto|nmap|dirbuster|gobuster)/i;

const DEFAULT_STATE = {
  adminKey: "",
  blockScanners: true,
  tcpProxyEndpoint: "",
  stealth: {
    sni: "",
    path: "/api/v2/telemetry/sync",
    fp: "chrome",
    earlyData: true,
    cleanIps: ["auto"]
  },
  nodes: [
    {
      id: "ry-eu-01",
      flag: "🇳🇱",
      name: "Amsterdam · EU-West",
      code: "NL",
      x: 496,
      y: 116,
      address: "auto",
      port: 443,
      tcpEndpoint: "",
      sni: "",
      ping: 42,
      load: 28,
      active: true
    },
    {
      id: "ry-us-01",
      flag: "🇺🇸",
      name: "Virginia · US-East",
      code: "US",
      x: 235,
      y: 118,
      address: "auto",
      port: 443,
      tcpEndpoint: "",
      sni: "",
      ping: 118,
      load: 19,
      active: true
    }
  ],
  users: [
    {
      id: "NX-20481",
      name: "dario_01",
      uuid: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      subToken: "nx_dario_9f8a2c",
      protocol: "all",
      quota: 150,
      used: 0,
      days: 30,
      on: true,
      lastSeen: 0
    }
  ],
  logs: [
    {
      title: "TCP Proxy Multi-Protocol Ready",
      detail: `پورت ${TCP_PORT} برای VLESS / Trojan / Shadowsocks تنظیم شد`,
      time: "اکنون",
      status: "Active"
    },
    {
      title: "Crash Guard & Router Active",
      detail: "محافظت در برابر EADDRINUSE و روتر /price-in/* فعال است",
      time: "اکنون",
      status: "Protected"
    }
  ]
};

function loadState() {
  try {
    if (!fs.existsSync(STATE_FILE)) {
      fs.writeFileSync(STATE_FILE, JSON.stringify(DEFAULT_STATE, null, 2), "utf8");
      return JSON.parse(JSON.stringify(DEFAULT_STATE));
    }
    const parsed = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    return {
      ...DEFAULT_STATE,
      ...parsed,
      stealth: { ...DEFAULT_STATE.stealth, ...(parsed.stealth || {}) },
      nodes: Array.isArray(parsed.nodes) ? parsed.nodes : DEFAULT_STATE.nodes,
      users: Array.isArray(parsed.users) ? parsed.users : DEFAULT_STATE.users,
      logs: Array.isArray(parsed.logs) ? parsed.logs : DEFAULT_STATE.logs
    };
  } catch (err) {
    return JSON.parse(JSON.stringify(DEFAULT_STATE));
  }
}

let state = loadState();
let saveTimer = null;

function persistState(immediate = false) {
  if (immediate) {
    try {
      fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), "utf8");
    } catch (e) {}
    return;
  }
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), "utf8");
    } catch (e) {}
  }, 1500);
}

function isUserAllowed(u) {
  if (!u || !u.on) return false;
  if ((Number(u.days) || 0) <= 0) return false;
  if ((Number(u.used) || 0) >= (Number(u.quota) || 0)) return false;
  return true;
}

function recordUserTraffic(userId, bytes) {
  if (!userId || bytes <= 0) return;
  const u = state.users.find(x => x.id === userId);
  if (!u) return;
  u.used = Math.round(((Number(u.used) || 0) + bytes / 1073741824) * 1000) / 1000;
  u.lastSeen = Date.now();
  persistState(false);
}

// --- Target Address Parser ---
function parseSocksAddress(buf, startOffset) {
  if (buf.length < startOffset + 1) return null;
  const atyp = buf[startOffset];
  let idx = startOffset + 1;
  let host = "";

  if (atyp === 1) {
    if (buf.length < idx + 6) return null;
    host = `${buf[idx]}.${buf[idx + 1]}.${buf[idx + 2]}.${buf[idx + 3]}`;
    idx += 4;
  } else if (atyp === 3) {
    if (buf.length < idx + 1) return null;
    const len = buf[idx];
    idx += 1;
    if (buf.length < idx + len + 2) return null;
    host = buf.subarray(idx, idx + len).toString("utf8");
    idx += len;
  } else if (atyp === 4) {
    if (buf.length < idx + 18) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(idx + i * 2).toString(16));
    host = parts.join(":");
    idx += 16;
  } else {
    return { error: true };
  }

  const port = buf.readUInt16BE(idx);
  idx += 2;
  return { host, port, nextOffset: idx };
}

// --- 1. VLESS Binary Parser ---
function formatUUID(buf) {
  const hex = buf.toString("hex");
  return (
    hex.slice(0, 8) + "-" +
    hex.slice(8, 12) + "-" +
    hex.slice(12, 16) + "-" +
    hex.slice(16, 20) + "-" +
    hex.slice(20, 32)
  ).toLowerCase();
}

function tryParseVless(buf) {
  if (buf.length < 24 || buf[0] !== 0x00) return null;
  const clientUuid = formatUUID(buf.subarray(1, 17));
  const user = state.users.find(u => (u.uuid || "").toLowerCase() === clientUuid);
  if (!user) return { error: "Unknown UUID" };
  if (!isUserAllowed(user)) return { error: "User disabled or quota exceeded" };

  const optLen = buf[17];
  const cmdIndex = 18 + optLen;
  if (buf.length < cmdIndex + 4) return "NEED_MORE";

  const command = buf[cmdIndex];
  if (command !== 1 && command !== 2) return { error: "Unsupported VLESS cmd" };
  const isUDP = command === 2;

  const portRemote = buf.readUInt16BE(cmdIndex + 1);
  const atyp = buf[cmdIndex + 3];
  let addrIndex = cmdIndex + 4;
  let addressRemote = "";

  if (atyp === 1) {
    if (buf.length < addrIndex + 4) return "NEED_MORE";
    addressRemote = `${buf[addrIndex]}.${buf[addrIndex + 1]}.${buf[addrIndex + 2]}.${buf[addrIndex + 3]}`;
    addrIndex += 4;
  } else if (atyp === 2) {
    const dLen = buf[addrIndex];
    addrIndex += 1;
    if (buf.length < addrIndex + dLen) return "NEED_MORE";
    addressRemote = buf.subarray(addrIndex, addrIndex + dLen).toString("utf8");
    addrIndex += dLen;
  } else if (atyp === 3) {
    if (buf.length < addrIndex + 16) return "NEED_MORE";
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(addrIndex + i * 2).toString(16));
    addressRemote = parts.join(":");
    addrIndex += 16;
  } else {
    return { error: "Invalid VLESS atyp" };
  }

  return {
    protocol: "vless",
    user,
    isUDP,
    addressRemote,
    portRemote,
    responseHeader: Buffer.from([buf[0], 0x00]),
    rawData: buf.subarray(addrIndex)
  };
}

// --- 2. Trojan Binary Parser ---
function tryParseTrojan(buf) {
  if (buf.length < 58) return null;
  if (buf[56] !== 0x0d || buf[57] !== 0x0a) return null;
  const hashHex = buf.subarray(0, 56).toString("ascii").toLowerCase();
  if (!/^[0-9a-f]{56}$/.test(hashHex)) return null;

  const user = state.users.find(u => {
    const expected = crypto.createHash("sha224").update(u.uuid || "").digest("hex");
    return expected === hashHex;
  });
  if (!user) return { error: "Invalid Trojan password" };
  if (!isUserAllowed(user)) return { error: "User disabled or quota exceeded" };

  if (buf.length < 62) return "NEED_MORE";
  const cmd = buf[58];
  if (cmd !== 0x01 && cmd !== 0x03) return { error: "Unsupported Trojan cmd" };
  const isUDP = cmd === 0x03;

  const addrInfo = parseSocksAddress(buf, 59);
  if (!addrInfo) return "NEED_MORE";
  if (addrInfo.error) return { error: "Invalid Trojan atyp" };
  if (buf.length < addrInfo.nextOffset + 2) return "NEED_MORE";

  if (buf[addrInfo.nextOffset] !== 0x0d || buf[addrInfo.nextOffset + 1] !== 0x0a) {
    return { error: "Malformed Trojan CRLF" };
  }

  return {
    protocol: "trojan",
    user,
    isUDP,
    addressRemote: addrInfo.host,
    portRemote: addrInfo.port,
    responseHeader: null,
    rawData: buf.subarray(addrInfo.nextOffset + 2)
  };
}

// --- 3. Shadowsocks AEAD (aes-128-gcm) ---
function evpBytesToKey(password, keyLen = 16) {
  const passBuf = Buffer.from(password, "utf8");
  const chunks = [];
  let total = 0;
  let prev = Buffer.alloc(0);
  while (total < keyLen) {
    prev = crypto.createHash("md5").update(Buffer.concat([prev, passBuf])).digest();
    chunks.push(prev);
    total += prev.length;
  }
  return Buffer.concat(chunks).subarray(0, keyLen);
}

function incNonce(nonce) {
  for (let i = 0; i < 12; i++) {
    nonce[i] = (nonce[i] + 1) & 0xff;
    if (nonce[i] !== 0) break;
  }
}

function ssDecryptBlock(subkey, nonce, cipherText, tag) {
  const decipher = crypto.createDecipheriv("aes-128-gcm", subkey, nonce);
  decipher.setAuthTag(tag);
  const out = Buffer.concat([decipher.update(cipherText), decipher.final()]);
  incNonce(nonce);
  return out;
}

function ssEncryptBlock(subkey, nonce, plainText) {
  const cipher = crypto.createCipheriv("aes-128-gcm", subkey, nonce);
  const enc = Buffer.concat([cipher.update(plainText), cipher.final()]);
  const tag = cipher.getAuthTag();
  incNonce(nonce);
  return Buffer.concat([enc, tag]);
}

function tryInitShadowsocks(buf) {
  if (buf.length < 34) return "NEED_MORE";
  const salt = buf.subarray(0, 16);
  const encLen = buf.subarray(16, 18);
  const lenTag = buf.subarray(18, 34);

  for (const user of state.users) {
    if (!isUserAllowed(user)) continue;
    try {
      const masterKey = evpBytesToKey(user.uuid, 16);
      const rxSubkey = Buffer.from(crypto.hkdfSync("sha1", masterKey, salt, Buffer.from("ss-subkey"), 16));
      const testNonce = Buffer.alloc(12, 0);
      const lenBuf = ssDecryptBlock(rxSubkey, testNonce, encLen, lenTag);
      const payloadLen = lenBuf.readUInt16BE(0) & 0x3fff;
      if (payloadLen <= 0 || payloadLen > 16383) continue;

      if (buf.length < 34 + payloadLen + 16) return "NEED_MORE";
      const encPayload = buf.subarray(34, 34 + payloadLen);
      const payloadTag = buf.subarray(34 + payloadLen, 34 + payloadLen + 16);
      const firstPlain = ssDecryptBlock(rxSubkey, testNonce, encPayload, payloadTag);

      const addrInfo = parseSocksAddress(firstPlain, 0);
      if (!addrInfo || addrInfo.error) return { error: "Invalid SS target address" };

      return {
        protocol: "ss",
        user,
        masterKey,
        rxSubkey,
        rxNonce: testNonce,
        addressRemote: addrInfo.host,
        portRemote: addrInfo.port,
        rawData: firstPlain.subarray(addrInfo.nextOffset),
        consumedBytes: 34 + payloadLen + 16
      };
    } catch (e) {}
  }
  return { error: "Shadowsocks auth failed" };
}

// --- Relay Bridge ---
function bridgeStreamToTarget({ clientSocket, session, initialEncryptedBuf, writeToClient, closeClient }) {
  let remoteSocket = null;
  let headerSent = false;
  let ssLeftover = initialEncryptedBuf || Buffer.alloc(0);

  let txSubkey = null;
  let txNonce = Buffer.alloc(12, 0);
  let txSaltSent = false;

  if (session.protocol === "ss") {
    const txSalt = crypto.randomBytes(16);
    txSubkey = Buffer.from(crypto.hkdfSync("sha1", session.masterKey, txSalt, Buffer.from("ss-subkey"), 16));
    session._txSalt = txSalt;
  }

  function encodeOutgoing(chunk) {
    recordUserTraffic(session.user.id, chunk.length);
    if (session.protocol === "ss") {
      const parts = [];
      if (!txSaltSent) {
        txSaltSent = true;
        parts.push(session._txSalt);
      }
      for (let off = 0; off < chunk.length; off += 0x3fff) {
        const slice = chunk.subarray(off, Math.min(chunk.length, off + 0x3fff));
        const lenBuf = Buffer.alloc(2);
        lenBuf.writeUInt16BE(slice.length, 0);
        parts.push(ssEncryptBlock(txSubkey, txNonce, lenBuf));
        parts.push(ssEncryptBlock(txSubkey, txNonce, slice));
      }
      return Buffer.concat(parts);
    }

    if (!headerSent && session.responseHeader) {
      headerSent = true;
      return Buffer.concat([session.responseHeader, chunk]);
    }
    return chunk;
  }

  function decodeIncoming(chunk) {
    recordUserTraffic(session.user.id, chunk.length);
    if (session.protocol !== "ss") return chunk;

    ssLeftover = Buffer.concat([ssLeftover, chunk]);
    const plainChunks = [];
    while (ssLeftover.length >= 18) {
      const lenNonceCopy = Buffer.from(session.rxNonce);
      let payloadLen = 0;
      try {
        const lenBuf = ssDecryptBlock(session.rxSubkey, lenNonceCopy, ssLeftover.subarray(0, 2), ssLeftover.subarray(2, 18));
        payloadLen = lenBuf.readUInt16BE(0) & 0x3fff;
      } catch (e) {
        closeClient();
        return Buffer.alloc(0);
      }
      if (ssLeftover.length < 18 + payloadLen + 16) break;
      try {
        ssDecryptBlock(session.rxSubkey, session.rxNonce, ssLeftover.subarray(0, 2), ssLeftover.subarray(2, 18));
        const plain = ssDecryptBlock(
          session.rxSubkey,
          session.rxNonce,
          ssLeftover.subarray(18, 18 + payloadLen),
          ssLeftover.subarray(18 + payloadLen, 18 + payloadLen + 16)
        );
        plainChunks.push(plain);
        ssLeftover = ssLeftover.subarray(18 + payloadLen + 16);
      } catch (e) {
        closeClient();
        return Buffer.alloc(0);
      }
    }
    return Buffer.concat(plainChunks);
  }

  function handleUdpDns(data) {
    let offset = 0;
    while (offset + 2 <= data.length) {
      const pktLen = data.readUInt16BE(offset);
      if (offset + 2 + pktLen > data.length) break;
      const dnsQuery = data.subarray(offset, offset + 2 + pktLen);
      offset += 2 + pktLen;

      const dnsSock = net.connect({ host: "8.8.4.4", port: 53 }, () => {
        dnsSock.write(dnsQuery);
      });
      dnsSock.on("data", resp => {
        writeToClient(encodeOutgoing(resp));
      });
      dnsSock.on("error", () => {});
    }
  }

  if (session.isUDP) {
    if (session.portRemote !== 53) {
      closeClient();
      return null;
    }
    if (session.rawData && session.rawData.length > 0) handleUdpDns(session.rawData);
    return {
      onClientData(chunk) {
        const plain = decodeIncoming(chunk);
        if (plain.length > 0) handleUdpDns(plain);
      },
      destroy() {}
    };
  }

  remoteSocket = net.connect({ host: session.addressRemote, port: session.portRemote }, () => {
    if (session.rawData && session.rawData.length > 0) remoteSocket.write(session.rawData);
    if (ssLeftover.length > 0 && session.protocol === "ss") {
      const extra = decodeIncoming(Buffer.alloc(0));
      if (extra.length > 0) remoteSocket.write(extra);
    }
  });

  remoteSocket.on("data", chunk => {
    const out = encodeOutgoing(chunk);
    const canContinue = writeToClient(out);
    if (!canContinue && !remoteSocket.destroyed) {
      remoteSocket.pause();
      clientSocket.once("drain", () => {
        if (remoteSocket && !remoteSocket.destroyed) remoteSocket.resume();
      });
    }
  });

  remoteSocket.on("end", closeClient);
  remoteSocket.on("error", closeClient);

  return {
    onClientData(chunk) {
      if (!remoteSocket || remoteSocket.destroyed) return;
      const plain = decodeIncoming(chunk);
      if (plain.length > 0) {
        const ok = remoteSocket.write(plain);
        if (!ok) {
          clientSocket.pause();
          remoteSocket.once("drain", () => {
            if (!clientSocket.destroyed) clientSocket.resume();
          });
        }
      }
    },
    destroy() {
      if (remoteSocket && !remoteSocket.destroyed) remoteSocket.destroy();
    }
  };
}

// --- RAW TCP PROXY SERVER ---
const rawTcpServer = net.createServer(clientSocket => {
  clientSocket.setNoDelay(true);
  let handshakeBuf = Buffer.alloc(0);
  let bridge = null;

  const cleanup = () => {
    if (bridge) bridge.destroy();
    if (!clientSocket.destroyed) clientSocket.destroy();
  };

  clientSocket.on("error", cleanup);
  clientSocket.on("close", cleanup);

  clientSocket.on("data", chunk => {
    if (bridge) {
      bridge.onClientData(chunk);
      return;
    }

    handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
    if (handshakeBuf.length > 8192) {
      cleanup();
      return;
    }

    let parsed = tryParseVless(handshakeBuf);
    if (!parsed) parsed = tryParseTrojan(handshakeBuf);
    if (!parsed) parsed = tryInitShadowsocks(handshakeBuf);

    if (parsed === "NEED_MORE") return;
    if (!parsed || parsed.error) {
      cleanup();
      return;
    }

    recordUserTraffic(parsed.user.id, handshakeBuf.length);
    const leftover = parsed.protocol === "ss" ? handshakeBuf.subarray(parsed.consumedBytes) : Buffer.alloc(0);
    handshakeBuf = Buffer.alloc(0);

    bridge = bridgeStreamToTarget({
      clientSocket,
      session: parsed,
      initialEncryptedBuf: leftover,
      writeToClient: out => (!clientSocket.destroyed ? clientSocket.write(out) : false),
      closeClient: cleanup
    });
  });
});

// --- Native WebSocket Upgrade Handler ---
function sendWsFrame(socket, opcode, payload) {
  if (!socket.writable) return true;
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return socket.write(Buffer.concat([header, payload]));
}

function handleWebSocketUpgrade(req, clientSocket, head) {
  const wsKey = req.headers["sec-websocket-key"];
  if (!wsKey) {
    clientSocket.destroy();
    return;
  }

  const acceptKey = crypto
    .createHash("sha1")
    .update(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");

  clientSocket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    `Sec-WebSocket-Accept: ${acceptKey}\r\n\r\n`
  );

  let rxBuf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  let bridge = null;

  const cleanup = () => {
    if (bridge) bridge.destroy();
    if (!clientSocket.destroyed) clientSocket.destroy();
  };

  clientSocket.on("error", cleanup);
  clientSocket.on("close", cleanup);

  function onWsPayload(payload) {
    if (bridge) {
      bridge.onClientData(payload);
      return;
    }
    let parsed = tryParseVless(payload);
    if (!parsed) parsed = tryParseTrojan(payload);
    if (!parsed || parsed === "NEED_MORE" || parsed.error) {
      cleanup();
      return;
    }
    recordUserTraffic(parsed.user.id, payload.length);
    bridge = bridgeStreamToTarget({
      clientSocket,
      session: parsed,
      initialEncryptedBuf: Buffer.alloc(0),
      writeToClient: out => sendWsFrame(clientSocket, 0x02, out),
      closeClient: () => {
        sendWsFrame(clientSocket, 0x08, Buffer.alloc(0));
        cleanup();
      }
    });
  }

  const earlyProto = req.headers["sec-websocket-protocol"];
  if (earlyProto) {
    try {
      const normalized = earlyProto.replace(/-/g, "+").replace(/_/g, "/");
      const edBuf = Buffer.from(normalized, "base64");
      if (edBuf.length >= 24) onWsPayload(edBuf);
    } catch (e) {}
  }

  function processFrames() {
    while (rxBuf.length >= 2) {
      const opcode = rxBuf[0] & 0x0f;
      const masked = (rxBuf[1] & 0x80) !== 0;
      let payloadLen = rxBuf[1] & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (rxBuf.length < 4) break;
        payloadLen = rxBuf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (rxBuf.length < 10) break;
        payloadLen = Number(rxBuf.readBigUInt64BE(2));
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (rxBuf.length < offset + maskLen + payloadLen) break;

      const maskKey = masked ? rxBuf.subarray(offset, offset + 4) : null;
      const payload = Buffer.from(rxBuf.subarray(offset + maskLen, offset + maskLen + payloadLen));
      rxBuf = rxBuf.subarray(offset + maskLen + payloadLen);

      if (masked) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      }

      if (opcode === 0x08) {
        sendWsFrame(clientSocket, 0x08, Buffer.alloc(0));
        cleanup();
        return;
      }
      if (opcode === 0x09) {
        sendWsFrame(clientSocket, 0x0a, payload);
        continue;
      }
      if (opcode === 0x01 || opcode === 0x02 || opcode === 0x00) {
        onWsPayload(payload);
      }
    }
  }

  clientSocket.on("data", chunk => {
    rxBuf = Buffer.concat([rxBuf, chunk]);
    processFrames();
  });

  if (rxBuf.length > 0) processFrames();
}

// --- Reverse Proxy to https://www.hcaptcha.com/ ---
async function proxyHCaptcha(req, res, parsedUrl) {
  try {
    const targetOrigin = "https://" + UPSTREAM_HOST;
    const targetUrl = targetOrigin + parsedUrl.pathname + parsedUrl.search;
    const reqOrigin = `${req.headers["x-forwarded-proto"] || "https"}://${req.headers.host}`;

    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (["host", "connection", "content-length", "cf-connecting-ip", "cf-ray", "x-forwarded-for", "x-real-ip"].includes(lk)) continue;
      headers[k] = v;
    }
    headers["Host"] = UPSTREAM_HOST;
    headers["Origin"] = targetOrigin;
    headers["Referer"] = targetOrigin + "/";

    const chunks = [];
    if (req.method !== "GET" && req.method !== "HEAD") {
      for await (const c of req) chunks.push(c);
    }

    const upstreamRes = await fetch(targetUrl, {
      method: req.method,
      headers,
      body: chunks.length ? Buffer.concat(chunks) : undefined,
      redirect: "manual"
    });

    const outHeaders = {};
    upstreamRes.headers.forEach((val, key) => {
      const lk = key.toLowerCase();
      if (["content-security-policy", "content-security-policy-report-only", "x-frame-options", "strict-transport-security", "content-encoding", "transfer-encoding", "content-length"].includes(lk)) return;
      if (lk === "location") {
        outHeaders[key] = val.replace(/^https?:\/\/www\.hcaptcha\.com/i, reqOrigin);
      } else {
        outHeaders[key] = val;
      }
    });

    const ct = upstreamRes.headers.get("content-type") || "";
    if (ct.includes("text/html")) {
      let html = await upstreamRes.text();
      html = html.replace(/https?:\/\/www\.hcaptcha\.com/gi, reqOrigin);
      outHeaders["Content-Type"] = "text/html; charset=utf-8";
      res.writeHead(upstreamRes.status, outHeaders);
      res.end(html);
      return;
    }

    const arrayBuf = await upstreamRes.arrayBuffer();
    res.writeHead(upstreamRes.status, outHeaders);
    res.end(Buffer.from(arrayBuf));
  } catch (err) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head><title>Verification Service</title></head><body><h3>Edge Verification Node Online</h3></body></html>");
  }
}

// --- Multi-Protocol Link Generator ---
function buildUserLinks(user, nodes, stealth, tcpEndpointGlobal, currentHost) {
  const cleanHost = String(currentHost || "example.com").split(":")[0];
  const basePath = (stealth.path || "/api/v2/telemetry/sync").trim();
  const sep = basePath.includes("?") ? "&" : "?";
  const edParam = stealth.earlyData !== false ? "&ed=2048" : "";
  const fpEnc = encodeURIComponent(stealth.fp || "chrome");
  const protoPref = (user.protocol || "all").toLowerCase();
  const links = [];

  for (const node of nodes.filter(n => n.active)) {
    const rawTcp = (node.tcpEndpoint || tcpEndpointGlobal || "").trim();
    const sni = (node.sni || stealth.sni || cleanHost).trim();
    const wsAddr = (!node.address || node.address === "auto") ? cleanHost : node.address.trim();
    const fullPath = encodeURIComponent(basePath + sep + "node=" + encodeURIComponent(node.id) + edParam);

    if (rawTcp && rawTcp.includes(":")) {
      const [tcpHost, tcpPort] = rawTcp.split(":");
      if (protoPref === "all" || protoPref === "vless") {
        const tag = encodeURIComponent(`${node.flag} ${node.name} [VLESS-TCP] | ${user.name}`);
        links.push(`vless://${user.uuid}@${tcpHost}:${tcpPort}?encryption=none&security=none&type=tcp#${tag}`);
      }
      if (protoPref === "all" || protoPref === "trojan") {
        const tag = encodeURIComponent(`${node.flag} ${node.name} [Trojan-TCP] | ${user.name}`);
        links.push(`trojan://${user.uuid}@${tcpHost}:${tcpPort}?security=none&type=tcp#${tag}`);
      }
      if (protoPref === "all" || protoPref === "ss") {
        const userInfo = Buffer.from(`aes-128-gcm:${user.uuid}`, "utf8").toString("base64");
        const tag = encodeURIComponent(`${node.flag} ${node.name} [SS-TCP] | ${user.name}`);
        links.push(`ss://${userInfo}@${tcpHost}:${tcpPort}#${tag}`);
      }
    }

    if (protoPref === "all" || protoPref === "vless") {
      const tag = encodeURIComponent(`${node.flag} ${node.name} [VLESS-WS] | ${user.name}`);
      links.push(`vless://${user.uuid}@${wsAddr}:${node.port || 443}?encryption=none&security=tls&sni=${encodeURIComponent(sni)}&fp=${fpEnc}&type=ws&path=${fullPath}&host=${encodeURIComponent(sni)}#${tag}`);
    }
    if (protoPref === "all" || protoPref === "trojan") {
      const tag = encodeURIComponent(`${node.flag} ${node.name} [Trojan-WS] | ${user.name}`);
      links.push(`trojan://${user.uuid}@${wsAddr}:${node.port || 443}?security=tls&sni=${encodeURIComponent(sni)}&fp=${fpEnc}&type=ws&path=${fullPath}&host=${encodeURIComponent(sni)}#${tag}`);
    }
  }
  return links;
}

// --- Cyberpunk HUD UI using String.raw (Zero Escape Bugs + Full /price-in/* SPA Router) ---
const PANEL_TEMPLATE = String.raw`<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#040812">
<title>NEXUS — CONTROL SYSTEM</title>
<style>
:root{
  --bg:#040812;--card:rgba(8,16,34,0.86);--cyan:#00e5ff;--blue:#3b82f6;
  --purple:#a855f7;--green:#10b981;--red:#f43f5e;--text:#e6f4ff;--muted:#6e88a8;--line:rgba(0,229,255,0.22);
}
*{box-sizing:border-box}
body{
  margin:0;
  background:
    radial-gradient(circle at 50% 18%, rgba(168,85,247,0.16) 0%, transparent 45%),
    radial-gradient(circle at 15% 40%, rgba(0,229,255,0.12) 0%, transparent 40%),
    radial-gradient(circle at 85% 45%, rgba(139,92,246,0.14) 0%, transparent 42%),
    linear-gradient(180deg, #03060f 0%, #060c1a 50%, #030711 100%);
  color:var(--text);font-family:Tahoma,system-ui,-apple-system,sans-serif;font-size:12px;min-height:100vh;overflow-x:hidden;
}
body::before{
  content:"";position:fixed;inset:0;
  background-image:linear-gradient(rgba(0,229,255,0.03) 1px, transparent 1px),linear-gradient(90deg, rgba(0,229,255,0.03) 1px, transparent 1px);
  background-size:38px 38px;pointer-events:none;z-index:0;
}
button,input,select,textarea{font:inherit}button{cursor:pointer;color:inherit}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;direction:ltr;text-align:left}
.hud-top{
  position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:10px 18px;background:rgba(4,9,20,0.94);backdrop-filter:blur(12px);
  border-bottom:1px solid var(--line);box-shadow:0 4px 30px rgba(0,229,255,0.08);flex-wrap:wrap;
}
.brand{display:flex;align-items:center;gap:10px;cursor:pointer}
.hex-logo{
  width:38px;height:38px;clip-path:polygon(50% 0%, 95% 25%, 95% 75%, 50% 100%, 5% 75%, 5% 25%);
  background:linear-gradient(135deg,var(--cyan),#2563eb);display:grid;place-items:center;color:#020813;font-weight:900;font-size:16px;
  box-shadow:0 0 20px rgba(0,229,255,0.6);
}
.brand-title b{display:block;font-size:16px;letter-spacing:2px;color:#fff;text-shadow:0 0 10px rgba(0,229,255,0.4)}
.brand-title small{display:block;font-size:9px;letter-spacing:1.4px;color:var(--cyan)}
.hud-tabs{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.hud-tabs button{background:transparent;border:0;color:var(--muted);padding:8px 12px;font-size:11px;font-weight:700;letter-spacing:.6px;position:relative;transition:.2s}
.hud-tabs button:hover{color:#fff}
.hud-tabs button.active{color:var(--cyan);text-shadow:0 0 12px rgba(0,229,255,0.65)}
.hud-tabs button.active::after{content:"";position:absolute;bottom:-11px;left:10%;right:10%;height:2px;background:var(--cyan);box-shadow:0 0 12px var(--cyan)}
.hud-right{display:flex;align-items:center;gap:10px}
.hud-icon-btn{width:34px;height:34px;border-radius:8px;border:1px solid rgba(0,229,255,0.25);background:rgba(10,20,40,0.85);display:grid;place-items:center;color:var(--cyan);transition:.18s}
.hud-icon-btn:hover{border-color:var(--cyan);box-shadow:0 0 12px rgba(0,229,255,0.3)}
.admin-pill{display:flex;align-items:center;gap:9px;padding:4px 10px;border-radius:20px;border:1px solid rgba(0,229,255,0.25);background:rgba(10,22,44,0.85)}
.admin-pill .av{width:26px;height:26px;border-radius:50%;background:linear-gradient(135deg,var(--cyan),var(--purple));display:grid;place-items:center;color:#030814;font-weight:900;font-size:11px}
.admin-pill b{display:block;font-size:10px;letter-spacing:1px}.admin-pill small{display:block;font-size:8px;color:var(--cyan)}
.route-bar{
  position:relative;z-index:5;background:rgba(6,13,28,0.85);border-bottom:1px solid rgba(0,229,255,0.14);
  padding:6px 18px;display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:10px;
}
.crumb-path{color:var(--cyan);font-family:monospace;direction:ltr}
.hud-shell{position:relative;z-index:1;display:grid;grid-template-columns:54px 1fr;min-height:calc(100vh - 140px)}
.rail{background:rgba(5,11,24,0.92);border-left:1px solid var(--line);display:flex;flex-direction:column;align-items:center;padding:14px 0;gap:10px}
.rail button{width:36px;height:36px;border-radius:9px;border:1px solid transparent;background:transparent;color:var(--muted);display:grid;place-items:center;font-size:15px;transition:.2s}
.rail button:hover,.rail button.active{color:var(--cyan);border-color:rgba(0,229,255,0.45);background:rgba(0,229,255,0.12);box-shadow:0 0 14px rgba(0,229,255,0.22)}
.workspace{padding:16px 18px 86px;max-width:1720px;width:100%;margin:0 auto}
.view{display:none}.view.active{display:block}
.cyber-box{background:var(--card);border:1px solid rgba(0,229,255,0.24);border-radius:12px;padding:15px;position:relative;box-shadow:inset 0 0 24px rgba(0,229,255,0.04), 0 10px 30px rgba(0,0,0,0.45)}
.cyber-box.purple{border-color:rgba(168,85,247,0.34);box-shadow:inset 0 0 24px rgba(168,85,247,0.06), 0 10px 30px rgba(0,0,0,0.45)}
.cyber-box::before,.cyber-box::after{content:"";position:absolute;width:10px;height:10px;border-color:var(--cyan);border-style:solid;pointer-events:none}
.cyber-box::before{top:-1px;right:-1px;border-width:2px 2px 0 0;border-top-right-radius:6px}
.cyber-box::after{bottom:-1px;left:-1px;border-width:0 0 2px 2px;border-bottom-left-radius:6px}
.cyber-box.purple::before,.cyber-box.purple::after{border-color:var(--purple)}
.box-head{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px}
.box-head h2{margin:0;font-size:13px;letter-spacing:1.2px;color:#fff;text-transform:uppercase}
.box-head p{margin:3px 0 0;font-size:10px;color:var(--muted)}
.badge-pill{font-size:9px;padding:3px 8px;border-radius:6px;border:1px solid rgba(0,229,255,0.3);background:rgba(0,229,255,0.08);color:var(--cyan)}
.badge-pill.purple{border-color:rgba(168,85,247,0.4);background:rgba(168,85,247,0.12);color:#d8b4fe}
.hud-grid-3{display:grid;grid-template-columns:1fr 1.65fr 1fr;gap:14px;align-items:stretch}
.gauge-wrap{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:6px 0 10px;position:relative}
.gauge-svg{width:176px;height:176px;filter:drop-shadow(0 0 14px rgba(0,229,255,0.35))}
.gauge-center{position:absolute;top:50%;left:50%;transform:translate(-50%,-52%);text-align:center}
.gauge-center small{display:block;font-size:8px;letter-spacing:1.4px;color:var(--muted)}
.gauge-center strong{display:block;font-size:28px;color:#fff;text-shadow:0 0 14px rgba(0,229,255,0.65);margin:2px 0}
.gauge-center span{font-size:9px;letter-spacing:1.5px;color:var(--green);font-weight:700}
.mini-4{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin:8px 0 14px}
.mini-stat{background:rgba(5,12,26,0.85);border:1px solid rgba(0,229,255,0.16);border-radius:8px;padding:7px 5px;text-align:center}
.mini-stat small{display:block;font-size:8px;color:var(--muted)}.mini-stat b{display:block;font-size:12px;color:#fff;margin-top:2px}
.proc-list{display:grid;gap:10px}.proc-item{display:grid;gap:4px}
.proc-top{display:flex;justify-content:space-between;align-items:center;font-size:10px}
.proc-top b{color:#e2f1ff}.proc-top span{color:var(--cyan);font-size:10px}
.proc-bar{height:5px;border-radius:6px;background:rgba(15,30,58,0.9);overflow:hidden;border:1px solid rgba(0,229,255,0.14)}
.proc-bar i{display:block;height:100%;background:linear-gradient(90deg,#2563eb,var(--cyan));box-shadow:0 0 8px var(--cyan)}
.map-stage{position:relative;height:215px;border-radius:10px;background:radial-gradient(ellipse at center, rgba(37,99,235,0.14) 0%, rgba(4,9,20,0.92) 78%);border:1px solid rgba(0,229,255,0.16);overflow:hidden}
.map-stage svg{width:100%;height:100%}
.net-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:12px 0}
.nkpi{background:rgba(6,14,30,0.85);border:1px solid rgba(0,229,255,0.16);border-radius:9px;padding:8px 10px}
.nkpi small{display:block;font-size:9px;color:var(--muted)}.nkpi strong{display:block;font-size:14px;color:#fff;margin:2px 0}.nkpi span{font-size:9px;color:var(--green)}
.wave-box{background:rgba(5,11,24,0.85);border:1px solid rgba(168,85,247,0.22);border-radius:10px;padding:10px 12px}
.wave-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:10px;color:var(--muted)}
.wave-box canvas{width:100%;height:92px;display:block}
.shield-stage{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:8px 0 12px}
.shield-ring{width:154px;height:154px;border-radius:50%;border:2px solid rgba(168,85,247,0.55);box-shadow:0 0 30px rgba(168,85,247,0.35), inset 0 0 24px rgba(168,85,247,0.25);display:grid;place-items:center;position:relative}
.shield-ring::before{content:"";position:absolute;inset:10px;border-radius:50%;border:1px dashed rgba(0,229,255,0.5)}
.shield-core{width:78px;height:86px;clip-path:polygon(50% 0%, 95% 18%, 95% 62%, 50% 100%, 5% 62%, 5% 18%);background:linear-gradient(160deg,rgba(168,85,247,0.35),rgba(59,130,246,0.25));border:2px solid #d8b4fe;display:grid;place-items:center;font-size:28px;color:#f3e8ff;text-shadow:0 0 15px #c084fc}
.sec-level{text-align:center;margin:10px 0 14px}
.sec-level small{display:block;font-size:9px;letter-spacing:1.4px;color:var(--muted)}
.sec-level strong{display:block;font-size:18px;letter-spacing:2px;color:#d8b4fe;text-shadow:0 0 12px rgba(168,85,247,0.6);margin:2px 0}
.sec-level span{font-size:9px;color:var(--cyan);letter-spacing:1px}
.threat-list{display:grid;gap:8px}
.threat-row{display:flex;align-items:center;justify-content:space-between;gap:8px;background:rgba(8,15,32,0.85);border:1px solid rgba(168,85,247,0.18);border-radius:8px;padding:7px 9px;font-size:10px}
.threat-row b{display:block;color:#eef4ff;font-size:10px}.threat-row small{color:var(--muted);font-size:9px}
.t-badge{padding:2px 7px;border-radius:5px;font-size:9px;background:rgba(16,185,129,0.14);border:1px solid rgba(16,185,129,0.35);color:#6ee7b7}
.hud-dock{position:fixed;bottom:0;left:0;right:0;z-index:18;background:rgba(4,9,20,0.96);backdrop-filter:blur(12px);border-top:1px solid var(--line);padding:8px 18px;display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:14px}
.dock-group{display:flex;align-items:center;gap:18px;flex-wrap:wrap}.dock-group.end{justify-content:flex-end}
.dock-metric small{display:block;font-size:8px;letter-spacing:1px;color:var(--muted)}.dock-metric b{font-size:13px;color:#fff}
.dock-center-btn{width:46px;height:46px;clip-path:polygon(50% 0%, 95% 25%, 95% 75%, 50% 100%, 5% 75%, 5% 25%);background:linear-gradient(135deg,var(--cyan),var(--purple));border:0;color:#030814;font-weight:900;font-size:18px;display:grid;place-items:center;box-shadow:0 0 22px rgba(0,229,255,0.55);transition:.2s}
.dock-center-btn:hover{transform:scale(1.08)}
.btn{border:1px solid rgba(0,229,255,0.32);background:rgba(10,22,44,0.92);padding:8px 13px;border-radius:8px;color:var(--text);font-size:11px;transition:.16s}
.btn:hover{border-color:var(--cyan);box-shadow:0 0 12px rgba(0,229,255,0.25)}
.btn.primary{border:0;background:linear-gradient(110deg,var(--cyan),#3b82f6);color:#030814;font-weight:800;box-shadow:0 0 16px rgba(0,229,255,0.35)}
.btn.danger{border-color:rgba(244,63,94,0.45);color:#fda4af}
.mini{background:rgba(14,28,54,0.92);border:1px solid rgba(0,229,255,0.25);color:#dbeafe;border-radius:6px;padding:5px 8px;font-size:10px}
.mini:hover{border-color:var(--cyan);color:#fff}.mini.cyan{border-color:rgba(0,229,255,0.5);color:var(--cyan)}.mini.red{border-color:rgba(244,63,94,0.45);color:#fda4af}
.toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap}
.input,.select,.textarea{background:rgba(4,10,22,0.92);border:1px solid rgba(0,229,255,0.25);color:var(--text);padding:8px 11px;border-radius:8px;outline:none}
.input:focus,.select:focus,.textarea:focus{border-color:var(--cyan);box-shadow:0 0 10px rgba(0,229,255,0.2)}
.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;white-space:nowrap}
th,td{padding:10px 12px;text-align:right;border-top:1px solid rgba(0,229,255,0.12);font-size:11px}
th{color:var(--cyan);background:rgba(6,14,30,0.9);font-size:10px;letter-spacing:.5px}
.tag{padding:3px 8px;border-radius:12px;font-size:9px;display:inline-block}
.tag.ok{background:rgba(16,185,129,0.16);color:#6ee7b7;border:1px solid rgba(16,185,129,0.35)}
.tag.off{background:rgba(244,63,94,0.16);color:#fda4af;border:1px solid rgba(244,63,94,0.35)}
.tag.proto{background:rgba(168,85,247,0.18);color:#e9d5ff;border:1px solid rgba(168,85,247,0.4);text-transform:uppercase}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.node-card{background:rgba(6,14,30,0.88);border:1px solid rgba(0,229,255,0.22);border-radius:11px;padding:13px}
.setting-row{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:12px 0;border-bottom:1px solid rgba(0,229,255,0.12)}
.setting-row:last-child{border:0}
.switch{appearance:none;width:40px;height:21px;border-radius:20px;background:#1e293b;position:relative;cursor:pointer;border:1px solid rgba(0,229,255,0.3)}
.switch:checked{background:rgba(0,229,255,0.35);border-color:var(--cyan)}
.switch::after{content:"";position:absolute;width:15px;height:15px;top:2px;right:2px;border-radius:50%;background:#fff;transition:.2s}
.switch:checked::after{right:21px;background:var(--cyan)}
.modal-bg{display:none;position:fixed;inset:0;background:rgba(2,6,16,0.84);backdrop-filter:blur(6px);z-index:30;place-items:center;padding:15px}
.modal-bg.show{display:grid}
.modal{width:min(520px,100%);background:#081226;border:1px solid var(--cyan);border-radius:14px;padding:20px;box-shadow:0 0 40px rgba(0,229,255,0.22);max-height:92vh;overflow:auto}
.modal h2{margin:0 0 4px;font-size:15px;color:var(--cyan)}.modal>p{margin:0 0 12px;font-size:11px;color:var(--muted)}
.field{margin:10px 0}.field label{display:block;font-size:10px;color:#93c5fd;margin-bottom:5px}.field input,.field select,.field textarea{width:100%}
.modal-actions{display:flex;gap:8px;margin-top:15px}.modal-actions>*{flex:1}
.code-box{background:#030814;border:1px solid rgba(0,229,255,0.28);border-radius:8px;padding:9px;font-size:11px;word-break:break-all;color:var(--cyan);margin-top:5px}
.qr-wrap{display:flex;justify-content:center;padding:10px;background:#030814;border:1px solid rgba(0,229,255,0.24);border-radius:10px;margin:8px 0}
.banner-tcp{background:rgba(0,229,255,0.08);border:1px solid rgba(0,229,255,0.35);border-radius:10px;padding:11px 14px;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.toast{position:fixed;bottom:68px;left:20px;z-index:40;background:#06202c;border:1px solid var(--cyan);color:#a5f3fc;padding:9px 14px;border-radius:9px;font-size:11px;opacity:0;transform:translateY(10px);transition:.2s;pointer-events:none}
.toast.show{opacity:1;transform:none}
@media(max-width:1180px){.hud-grid-3{grid-template-columns:1fr}.two-col{grid-template-columns:1fr}}
@media(max-width:740px){.hud-shell{grid-template-columns:1fr}.rail{display:none}.hud-dock{grid-template-columns:1fr;text-align:center}.dock-group,.dock-group.end{justify-content:center}}
</style>
</head>
<body>

<header class="hud-top">
  <div class="brand" data-route="/price-in/dashboard">
    <div class="hex-logo">N</div>
    <div class="brand-title">
      <b>NEXUS</b>
      <small>TCP PROXY · ADVANCED ROUTER</small>
    </div>
  </div>
  <nav class="hud-tabs">
    <button data-route="/price-in/dashboard" data-view="dashboard">DASHBOARD · داشبورد</button>
    <button data-route="/price-in/users" data-view="users">USERS · کاربران</button>
    <button data-route="/price-in/systems" data-view="servers">SYSTEMS · TCP Proxy</button>
    <button data-route="/price-in/network" data-view="shield">NETWORK · سپر استتار</button>
    <button data-route="/price-in/config" data-view="settings">CONFIG · هسته و بکاپ</button>
  </nav>
  <div class="hud-right">
    <button class="hud-icon-btn" id="syncBtn" title="همگام‌سازی">↻</button>
    <button class="hud-icon-btn" id="quickAdd" title="کاربر جدید">＋</button>
    <div class="admin-pill">
      <div class="av">D</div>
      <div><b>DARIO-01</b><small>Railway Admin</small></div>
    </div>
  </div>
</header>

<div class="route-bar">
  <div>مسیر فعال روتر: <span class="crumb-path" id="routeDisplay">/price-in/dashboard</span></div>
  <div style="display:flex;gap:6px">
    <button class="mini" data-route="/price-in/users">مدیریت کاربران</button>
    <button class="mini cyan" data-route="/price-in/systems">تنظیم TCP Proxy</button>
  </div>
</div>

<div class="hud-shell">
  <aside class="rail">
    <button data-route="/price-in/dashboard" data-view="dashboard" title="داشبورد">▦</button>
    <button data-route="/price-in/users" data-view="users" title="کاربران">♙</button>
    <button data-route="/price-in/systems" data-view="servers" title="TCP Proxy و سرورها">◈</button>
    <button data-route="/price-in/network" data-view="shield" title="سپر امنیتی">🛡</button>
    <button data-route="/price-in/config" data-view="settings" title="تنظیمات">⚙</button>
  </aside>

  <main class="workspace">
    <section class="view active" id="view-dashboard">
      <div class="banner-tcp">
        <div>
          <b style="color:var(--cyan)">⚡ وضعیت Railway TCP Proxy (پورت داخلی __TCP_PORT__):</b>
          <span id="tcpBannerText" class="mono" style="margin-right:8px;color:#fff">در حال بررسی...</span>
        </div>
        <button class="mini cyan" data-route="/price-in/systems">تنظیم آدرس TCP Proxy</button>
      </div>

      <div class="hud-grid-3">
        <div class="cyber-box">
          <div class="box-head">
            <div><h2>SYSTEM OVERVIEW</h2><p>پشتیبانی هم‌زمان VLESS / Trojan / Shadowsocks</p></div>
            <span class="badge-pill">TCP + WS</span>
          </div>
          <div class="gauge-wrap">
            <svg class="gauge-svg" viewBox="0 0 180 180">
              <circle cx="90" cy="90" r="74" fill="none" stroke="rgba(0,229,255,0.14)" stroke-width="6" stroke-dasharray="4 4"/>
              <circle cx="90" cy="90" r="62" fill="none" stroke="rgba(59,130,246,0.22)" stroke-width="10"/>
              <circle cx="90" cy="90" r="62" fill="none" stroke="#00e5ff" stroke-width="10" stroke-linecap="round" stroke-dasharray="389" stroke-dashoffset="12" transform="rotate(-90 90 90)"/>
            </svg>
            <div class="gauge-center">
              <small>MULTI-PROTOCOL</small>
              <strong>99%</strong>
              <span>ONLINE</span>
            </div>
          </div>
          <div class="mini-4">
            <div class="mini-stat"><small>USERS</small><b id="ovUsers">1</b></div>
            <div class="mini-stat"><small>ACTIVE</small><b id="ovActive">1</b></div>
            <div class="mini-stat"><small>TCP PORT</small><b>__TCP_PORT__</b></div>
            <div class="mini-stat"><small>API PING</small><b id="ovLat">--ms</b></div>
          </div>
          <div class="box-head" style="margin-bottom:8px">
            <div><h2 style="font-size:11px">ACTIVE PROCESSES · اشتراک‌های فعال</h2></div>
            <button class="mini cyan" data-route="/price-in/users">مدیریت همه</button>
          </div>
          <div class="proc-list" id="procList"></div>
        </div>

        <div class="cyber-box">
          <div class="box-head">
            <div><h2>GLOBAL NETWORK</h2><p>شبکه مولتی پروتکل + استتار hCaptcha</p></div>
            <span class="badge-pill">3 PROTOCOLS</span>
          </div>
          <div class="map-stage">
            <svg viewBox="0 0 900 320" preserveAspectRatio="xMidYMid meet">
              <defs>
                <radialGradient id="nodeGlow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stop-color="#00e5ff" stop-opacity="1"/>
                  <stop offset="50%" stop-color="#a855f7" stop-opacity="0.55"/>
                  <stop offset="100%" stop-color="#a855f7" stop-opacity="0"/>
                </radialGradient>
              </defs>
              <g fill="rgba(26,54,104,0.45)" stroke="rgba(0,229,255,0.28)" stroke-width="1">
                <path d="M120,65 L235,55 L275,95 L245,145 L195,165 L165,135 L130,105 Z"/>
                <path d="M245,185 L295,195 L315,245 L280,295 L255,280 L240,225 Z"/>
                <path d="M445,65 L565,55 L585,115 L535,135 L465,130 L445,95 Z"/>
                <path d="M455,148 L545,148 L575,205 L535,275 L495,270 L465,205 Z"/>
                <path d="M585,65 L765,65 L795,145 L725,185 L625,175 L585,125 Z"/>
                <path d="M715,215 L795,215 L805,265 L735,275 L710,245 Z"/>
              </g>
              <g id="mapArcs"></g>
              <g id="mapNodes"></g>
            </svg>
          </div>
          <div class="net-kpis">
            <div class="nkpi"><small>RAW TCP PROTOCOLS</small><strong>VLESS · Trojan · SS</strong><span>Port __TCP_PORT__ Active</span></div>
            <div class="nkpi"><small>WS TLS FALLBACK</small><strong>VLESS · Trojan</strong><span>Port 443 HTTPS</span></div>
            <div class="nkpi"><small>DATA TRANSFER</small><strong id="kpiTraffic">0.00 GB</strong><span>Metered</span></div>
            <div class="nkpi"><small>CAMOUFLAGE</small><strong>hCaptcha</strong><span>Root Proxied</span></div>
          </div>
          <div class="wave-box">
            <div class="wave-head">
              <span>NETWORK ACTIVITY · ترافیک زنده سرور</span>
              <span style="color:var(--cyan)">24 HOURS</span>
            </div>
            <canvas id="waveCanvas"></canvas>
          </div>
        </div>

        <div class="cyber-box purple">
          <div class="box-head">
            <div><h2>SECURITY STATUS</h2><p>سپر ضد شناسایی و مسدودسازی اسکنرها</p></div>
            <span class="badge-pill purple">SHIELD ON</span>
          </div>
          <div class="shield-stage">
            <div class="shield-ring"><div class="shield-core">🛡</div></div>
            <div class="sec-level">
              <small>CIPHER &amp; STEALTH</small>
              <strong>AEAD-GCM</strong>
              <span>MULTI-PROTOCOL ENGINE</span>
            </div>
          </div>
          <div class="box-head" style="margin-bottom:8px">
            <div><h2 style="font-size:11px">THREAT DETECTION · رویدادهای زنده</h2></div>
            <button class="mini" data-route="/price-in/network">تنظیمات سپر</button>
          </div>
          <div class="threat-list" id="threatList"></div>
        </div>
      </div>
    </section>

    <section class="view" id="view-users">
      <div class="cyber-box">
        <div class="toolbar">
          <div>
            <h2 style="margin:0;font-size:14px">مدیریت کاربران و پروتکل‌ها (/price-in/users)</h2>
            <p style="margin:3px 0 0;font-size:10px;color:var(--muted)">گزینه ALL تمام پروتکل‌های VLESS، Trojan و Shadowsocks را روی TCP Proxy و WS خروجی می‌دهد</p>
          </div>
          <div style="display:flex;gap:7px;flex-wrap:wrap">
            <input class="input" id="search" placeholder="جستجو نام یا UUID...">
            <select class="select" id="statusFilter"><option value="all">همه وضعیت‌ها</option><option value="on">فعال</option><option value="off">غیرفعال</option></select>
            <button class="btn primary" id="add">＋ کاربر جدید</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>کاربر</th><th>پروتکل مجاز</th><th>UUID / رمز</th><th>سهمیه</th><th>مصرف</th><th>اعتبار</th><th>وضعیت</th><th>عملیات</th></tr></thead>
            <tbody id="usersRows"></tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="view" id="view-servers">
      <div class="cyber-box" style="margin-bottom:14px">
        <div class="toolbar">
          <div>
            <h2 style="margin:0;font-size:14px">تنظیمات اصلی Railway TCP Proxy (/price-in/systems)</h2>
            <p style="margin:3px 0 0;font-size:10px;color:var(--muted)">در Railway وارد Settings → Networking → TCP Proxy شوید، پورت __TCP_PORT__ را وارد کنید و آدرس ساخته‌شده را اینجا بزنید:</p>
          </div>
          <button class="btn primary" id="saveTcpGlobalBtn">💾 ذخیره TCP Proxy</button>
        </div>
        <div class="two-col">
          <div class="field"><label>آدرس عمومی TCP Proxy در Railway (Host:Port)</label><input class="input mono" id="globalTcpInput" placeholder="monorail.proxy.rlwy.net:45123"></div>
          <div class="field"><label>پورت داخلی کانتینر (Internal Container Port)</label><input class="input mono" value="__TCP_PORT__" readonly></div>
        </div>
      </div>

      <div class="cyber-box">
        <div class="toolbar">
          <div>
            <h2 style="margin:0;font-size:14px">نودهای مولتی لوکیشن</h2>
            <p style="margin:3px 0 0;font-size:10px;color:var(--muted)">برای هر نود می‌توانید TCP Endpoint اختصاصی یا پیش‌فرض بالا را استفاده کنید</p>
          </div>
          <button class="btn primary" id="addNodeBtn">＋ افزودن لوکیشن</button>
        </div>
        <div class="two-col" id="serverCards"></div>
      </div>
    </section>

    <section class="view" id="view-shield">
      <div class="cyber-box purple">
        <div class="toolbar">
          <div>
            <h2 style="margin:0;font-size:14px">تنظیمات استتار و تونل پشتیبان WebSocket (/price-in/network)</h2>
            <p style="margin:3px 0 0;font-size:10px;color:var(--muted)">مسیر / سایت www.hcaptcha.com را پروکسی می‌کند و پنل از زیرمسیرهای /price-in/* باز می‌شود</p>
          </div>
          <button class="btn primary" id="saveShieldBtn">💾 ذخیره تنظیمات</button>
        </div>
        <div class="two-col">
          <div class="field"><label>دامنه SNI / Host برای WS</label><input class="input mono" id="shSni" placeholder="__SAFE_HOST__"></div>
          <div class="field"><label>مسیر تونل WebSocket (WS Path)</label><input class="input mono" id="shPath" placeholder="/api/v2/telemetry/sync"></div>
          <div class="field"><label>اثر انگشت مرورگر (uTLS Fingerprint)</label>
            <select class="select" id="shFp"><option value="chrome">chrome (پیشنهادی)</option><option value="firefox">firefox</option><option value="safari">safari</option><option value="ios">ios</option><option value="randomized">randomized</option></select>
          </div>
          <div class="field"><label>رمز ورود مدیر پنل /price-in</label><input class="input" id="shAdminKey" type="password" placeholder="خالی = بدون قفل ورود"></div>
        </div>
        <div class="setting-row">
          <div><b>مسدودسازی ربات‌های اسکنر (Anti-Probe Shield)</b><small style="display:block;color:var(--muted)">بلاک کردن خودکار Censys، Shodan، ZGrab و Masscan</small></div>
          <input class="switch" type="checkbox" id="shScanners">
        </div>
      </div>
    </section>

    <section class="view" id="view-settings">
      <div class="cyber-box">
        <div class="toolbar">
          <div><h2 style="margin:0;font-size:14px">تنظیمات سیستم و پشتیبان‌گیری (/price-in/config)</h2><p style="margin:3px 0 0;font-size:10px;color:var(--muted)">ذخیره‌سازی فایل JSON روی دیسک/والیوم Railway</p></div>
          <span class="badge-pill">RAILWAY ENGINE</span>
        </div>
        <div class="setting-row"><div><b>دانلود بکاپ کامل JSON</b><small style="display:block;color:var(--muted)">خروجی کاربران، نودها و تنظیمات</small></div><button class="mini cyan" id="exportJsonBtn">⇩ دانلود بکاپ</button></div>
        <div class="setting-row"><div><b>بازنشانی تنظیمات پیش‌فرض</b><small style="display:block;color:var(--muted)">بازگردانی مقادیر اولیه</small></div><button class="mini red" id="resetKvBtn">بازنشانی</button></div>
      </div>
    </section>
  </main>
</div>

<footer class="hud-dock">
  <div class="dock-group">
    <div class="dock-metric"><small>SYSTEM TIME</small><b class="mono" id="dockTime">--:--:--</b></div>
    <div class="dock-metric"><small>TCP PROXY PORT</small><b class="mono" style="color:var(--cyan)">__TCP_PORT__</b></div>
    <div class="dock-metric"><small>PROTOCOLS</small><b>VLESS · Trojan · SS</b></div>
  </div>
  <button class="dock-center-btn" id="dockQuickAdd" title="ایجاد سریع کاربر">＋</button>
  <div class="dock-group end">
    <div class="dock-metric"><small>DATA STREAM</small><b id="dockStream">0.00 GB</b></div>
    <div class="dock-metric"><small>API LATENCY</small><b id="dockLatency" style="color:var(--green)">-- ms</b></div>
    <div class="dock-metric"><small>CAMOUFLAGE</small><b>hCaptcha</b></div>
  </div>
</footer>

<div class="modal-bg" id="userModal">
  <div class="modal">
    <h2 id="uModalTitle">افزودن کاربر جدید</h2>
    <p>کاربر با UUID اختصاصی ساخته می‌شود و روی همه پروتکل‌های انتخابی کار می‌کند.</p>
    <div class="field"><label>نام کاربری (انگلیسی)</label><input class="input mono" id="fName" placeholder="مثلاً dario_pro"></div>
    <div class="field"><label>پروتکل اشتراک</label>
      <select class="select" id="fProto">
        <option value="all">ALL — همه پروتکل‌ها هم‌زمان (VLESS + Trojan + Shadowsocks)</option>
        <option value="vless">VLESS (TCP Proxy + WS)</option>
        <option value="trojan">Trojan (TCP Proxy + WS)</option>
        <option value="ss">Shadowsocks AEAD aes-128-gcm (TCP Proxy)</option>
      </select>
    </div>
    <div class="field"><label>UUID / رمز اختصاصی (خالی = تولید خودکار)</label><input class="input mono" id="fUuid" placeholder="خودکار ساخته می‌شود"></div>
    <div class="two-col">
      <div class="field"><label>سهمیه (GB)</label><input class="input" id="fQuota" type="number" min="1" value="100"></div>
      <div class="field"><label>اعتبار (روز)</label><input class="input" id="fDays" type="number" min="1" value="30"></div>
    </div>
    <div class="modal-actions"><button class="btn primary" id="saveUserBtn">ذخیره کاربر</button><button class="btn" data-close-modal="1">انصراف</button></div>
  </div>
</div>

<div class="modal-bg" id="nodeModal">
  <div class="modal">
    <h2 id="nModalTitle">افزودن نود لوکیشن</h2>
    <p>تنظیم آدرس TCP Proxy و دامنه WS برای این لوکیشن.</p>
    <div class="two-col">
      <div class="field"><label>پرچم</label><input class="input" id="nFlag" value="🇩🇪"></div>
      <div class="field"><label>نام لوکیشن</label><input class="input" id="nName" placeholder="Frankfurt · DE-01"></div>
    </div>
    <div class="field"><label>TCP Proxy اختصاصی این نود (خالی = استفاده از تنظیم سراسری)</label><input class="input mono" id="nTcp" placeholder="monorail.proxy.rlwy.net:45123"></div>
    <div class="two-col">
      <div class="field"><label>دامنه WS (یا auto)</label><input class="input mono" id="nAddr" value="auto"></div>
      <div class="field"><label>پورت WS TLS</label><input class="input" id="nPort" type="number" value="443"></div>
    </div>
    <div class="modal-actions"><button class="btn primary" id="saveNodeBtn">ذخیره نود</button><button class="btn" data-close-modal="1">انصراف</button></div>
  </div>
</div>

<div class="modal-bg" id="subModal">
  <div class="modal">
    <h2 id="sModalTitle">لینک اشتراک چندپروتکله</h2>
    <p>لینک اشتراک را در v2rayNG، Hiddify یا Streisand وارد کنید تا همه پروتکل‌ها (TCP Proxy + WS) اضافه شوند:</p>
    <div class="qr-wrap"><canvas id="qrCanvas" width="168" height="168"></canvas></div>
    <div class="field"><label>Subscription URL (یکپارچه)</label><div class="code-box mono" id="subUrlBox"></div></div>
    <div style="display:flex;gap:8px;margin-top:8px"><button class="btn primary" style="flex:1" id="copySubBtn">📋 کپی لینک اشتراک</button><button class="btn" id="copyRawConfigsBtn">📋 کپی همه کانفیگ‌ها</button></div>
    <div class="field" style="margin-top:12px"><label>کانفیگ‌های تکی (VLESS-TCP / Trojan-TCP / SS-TCP / WS)</label><div id="singleLinksList" style="display:grid;gap:6px;max-height:190px;overflow:auto"></div></div>
    <div class="modal-actions"><button class="btn" data-close-modal="1">بستن</button></div>
  </div>
</div>

<div class="modal-bg" id="authModal">
  <div class="modal">
    <h2>🔐 احراز هویت مدیر NEXUS</h2>
    <p>برای ورود به کنسول /price-in رمز عبور را وارد کنید.</p>
    <div class="field"><label>رمز عبور پنل</label><input class="input" id="authPassInput" type="password" placeholder="رمز مدیر..."></div>
    <div class="modal-actions"><button class="btn primary" id="authUnlockBtn">ورود به سیستم</button></div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const $ = id => document.getElementById(id);
let state = { adminKey: "", blockScanners: true, tcpProxyEndpoint: "", stealth: {}, nodes: [], users: [], logs: [] };
let editingUser = null, editingNode = null, currentSubUser = null;
window._subLinks = [];
let savedAdminKey = "";
try { savedAdminKey = localStorage.getItem("nexus_admin_key") || ""; } catch(e) {}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(window._tt);
  window._tt = setTimeout(() => t.classList.remove("show"), 2600);
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function(c) {
    return { "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c];
  });
}

async function copyText(txt) {
  try {
    await navigator.clipboard.writeText(txt);
    toast("در کلیپ‌بورد کپی شد ✓");
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast("کپی شد ✓");
  }
}

function drawQrVisual(text) {
  const canvas = $("qrCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const size = 21, scale = 8;
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#040812";
  function finder(ox, oy) {
    for (let y = 0; y < 7; y++) {
      for (let x = 0; x < 7; x++) {
        if (x === 0 || x === 6 || y === 0 || y === 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)) {
          ctx.fillRect((ox + x) * scale, (oy + y) * scale, scale, scale);
        }
      }
    }
  }
  finder(0, 0); finder(size - 7, 0); finder(0, size - 7);
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) { hash ^= text.charCodeAt(i); hash = Math.imul(hash, 16777619); }
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if ((x < 8 && y < 8) || (x >= size - 8 && y < 8) || (x < 8 && y >= size - 8)) continue;
      hash = (Math.imul(hash ^ (x * 37 + y * 131), 1664525) + 1013904223) >>> 0;
      if ((hash & 1) === 1) ctx.fillRect(x * scale, y * scale, scale, scale);
    }
  }
}

function drawWaveChart() {
  const c = $("waveCanvas");
  if (!c) return;
  const r = c.getBoundingClientRect();
  if (!r.width) return;
  const d = window.devicePixelRatio || 1;
  c.width = r.width * d;
  c.height = r.height * d;
  const ctx = c.getContext("2d");
  ctx.scale(d, d);
  const w = r.width, h = r.height;
  ctx.clearRect(0, 0, w, h);
  const pts1 = [28, 36, 32, 54, 48, 72, 62, 58, 76, 65, 82, 74];
  const pts2 = [18, 22, 26, 34, 30, 44, 38, 42, 51, 46, 56, 49];
  function renderWave(pts, stroke, fillTop) {
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, "rgba(4,8,18,0)");
    ctx.beginPath();
    pts.forEach(function(v, i) {
      const x = (i / (pts.length - 1)) * w;
      const y = h - (v / 100) * (h - 14) - 6;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
    ctx.fillStyle = grad; ctx.fill();
  }
  renderWave(pts1, "#00e5ff", "rgba(0,229,255,0.28)");
  renderWave(pts2, "#a855f7", "rgba(168,85,247,0.32)");
}

function renderWorldNodes() {
  const arcsG = $("mapArcs"), nodesG = $("mapNodes");
  if (!arcsG || !nodesG) return;
  const activeNodes = state.nodes.filter(n => n.active);
  const coords = activeNodes.map(function(n, i) {
    return {
      x: Number(n.x) || (200 + ((i * 145) % 560)),
      y: Number(n.y) || (95 + ((i * 47) % 140)),
      name: n.code || n.name.slice(0, 4)
    };
  });
  let arcsHtml = "";
  for (let i = 0; i < coords.length - 1; i++) {
    const a = coords[i], b = coords[i + 1];
    arcsHtml += '<path d="M' + a.x + ',' + a.y + ' Q' + ((a.x + b.x) / 2) + ',' + (Math.min(a.y, b.y) - 32) + ' ' + b.x + ',' + b.y + '" fill="none" stroke="rgba(0,229,255,0.45)" stroke-width="1.4" stroke-dasharray="4 3"/>';
  }
  arcsG.innerHTML = arcsHtml;
  nodesG.innerHTML = coords.map(function(pt) {
    return '<circle cx="' + pt.x + '" cy="' + pt.y + '" r="16" fill="url(#nodeGlow)"/><circle cx="' + pt.x + '" cy="' + pt.y + '" r="4" fill="#00e5ff" stroke="#ffffff" stroke-width="1.2"/><text x="' + pt.x + '" y="' + (pt.y - 9) + '" fill="#e6f4ff" font-size="9" font-family="monospace" text-anchor="middle">' + esc(pt.name) + '</text>';
  }).join("");
}

const ROUTE_VIEW_MAP = {
  "": "dashboard",
  "dashboard": "dashboard",
  "users": "users",
  "systems": "servers",
  "servers": "servers",
  "network": "shield",
  "shield": "shield",
  "config": "settings",
  "settings": "settings"
};

function navigateTo(routePath, pushHistory = true) {
  let cleanPath = String(routePath || "/price-in/dashboard").split("?")[0];
  if (!cleanPath.startsWith("/price-in")) {
    cleanPath = "/price-in/" + cleanPath.replace(/^\/+/, "");
  }
  const subPath = cleanPath.replace(/^\/price-in\/?/, "").replace(/\/+$/, "");
  const segments = subPath ? subPath.split("/") : [];
  const head = (segments[0] || "dashboard").toLowerCase();

  if (head === "sub" && segments[1]) {
    activateView("users");
    if (state.users && state.users.length) openSubModal(segments[1]);
  } else if (head === "user" && segments[1]) {
    activateView("users");
    const targetU = (state.users || []).find(x => x.id === segments[1]);
    if (targetU) openUserModal(targetU);
  } else {
    const viewName = ROUTE_VIEW_MAP[head] || "dashboard";
    activateView(viewName);
  }

  $("routeDisplay").textContent = cleanPath;
  document.querySelectorAll("[data-route]").forEach(function(el) {
    const elRoute = el.getAttribute("data-route");
    el.classList.toggle("active", elRoute === cleanPath);
  });

  if (pushHistory && location.pathname !== cleanPath) {
    try {
      history.pushState({ route: cleanPath }, "", cleanPath);
    } catch (e) {}
  }
}

function activateView(v) {
  document.querySelectorAll(".view").forEach(function(x) {
    x.classList.toggle("active", x.id === "view-" + v);
  });
  document.querySelectorAll("[data-view]").forEach(function(x) {
    x.classList.toggle("active", x.dataset.view === v);
  });
  if (v === "dashboard") setTimeout(drawWaveChart, 50);
}

window.addEventListener("popstate", function() {
  navigateTo(location.pathname, false);
});

async function loadFromServer() {
  const t0 = performance.now();
  try {
    const res = await fetch("/api/state", { headers: { "X-Admin-Key": savedAdminKey } });
    if (res.status === 401) {
      $("authModal").classList.add("show");
      return;
    }
    state = await res.json();
    const ms = Math.max(1, Math.round(performance.now() - t0));
    $("ovLat").textContent = ms + "ms";
    $("dockLatency").textContent = ms + " ms";
    renderAll();
    if (location.pathname.startsWith("/price-in/sub/") || location.pathname.startsWith("/price-in/user/")) {
      navigateTo(location.pathname, false);
    }
  } catch (err) {
    toast("خطا در دریافت اطلاعات از سرور");
  }
}

async function pushToServer(logTitle, logDetail, statusBadge) {
  if (logTitle) {
    state.logs.unshift({
      title: logTitle,
      detail: logDetail || "",
      time: new Date().toLocaleTimeString("fa-IR"),
      status: statusBadge || "Synced"
    });
    state.logs = state.logs.slice(0, 35);
  }
  const t0 = performance.now();
  const res = await fetch("/api/state", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Admin-Key": savedAdminKey },
    body: JSON.stringify(state)
  });
  if (res.status === 401) {
    $("authModal").classList.add("show");
    return;
  }
  const ms = Math.max(1, Math.round(performance.now() - t0));
  $("ovLat").textContent = ms + "ms";
  $("dockLatency").textContent = ms + " ms";
  renderAll();
}

function closeModals() {
  document.querySelectorAll(".modal-bg").forEach(function(m) {
    if (m.id !== "authModal") m.classList.remove("show");
  });
  if (location.pathname.startsWith("/price-in/sub/") || location.pathname.startsWith("/price-in/user/")) {
    navigateTo("/price-in/users", true);
  }
}

function renderAll() {
  const activeUsers = state.users.filter(u => u.on);
  const totalUsed = state.users.reduce((a, u) => a + (Number(u.used) || 0), 0);

  $("ovUsers").textContent = state.users.length;
  $("ovActive").textContent = activeUsers.length;
  $("kpiTraffic").textContent = totalUsed.toFixed(2) + " GB";
  $("dockStream").textContent = totalUsed.toFixed(2) + " GB";

  if (state.tcpProxyEndpoint) {
    $("tcpBannerText").textContent = state.tcpProxyEndpoint + " (فعال برای VLESS / Trojan / Shadowsocks)";
  } else {
    $("tcpBannerText").textContent = "تنظیم نشده — آدرس TCP Proxy را در تب SYSTEMS وارد کنید";
  }

  $("procList").innerHTML = state.users.slice(0, 5).map(function(u) {
    const pct = Math.min(100, Math.round(((Number(u.used) || 0) / Math.max(1, Number(u.quota) || 1)) * 100));
    return '<div class="proc-item"><div class="proc-top"><b>' + esc(u.name) + ' <span style="color:var(--muted);font-weight:400">[' + esc((u.protocol || "all").toUpperCase()) + ']</span></b><span>' + (Number(u.used) || 0).toFixed(1) + '/' + u.quota + ' GB</span></div><div class="proc-bar"><i style="width:' + Math.max(6, pct) + '%"></i></div></div>';
  }).join("") || '<div style="color:var(--muted);font-size:10px">کاربری ثبت نشده است</div>';

  $("threatList").innerHTML = state.logs.slice(0, 5).map(function(l) {
    return '<div class="threat-row"><div><b>' + esc(l.title) + '</b><small>' + esc(l.detail) + ' · ' + esc(l.time) + '</small></div><span class="t-badge">' + esc(l.status || "Active") + '</span></div>';
  }).join("") || '<div style="color:var(--muted);font-size:10px">رویدادی ثبت نشده است</div>';

  renderWorldNodes();
  drawWaveChart();

  const q = ($("search").value || "").toLowerCase();
  const f = $("statusFilter").value;
  const filtered = state.users.filter(function(u) {
    return (u.name.toLowerCase().includes(q) || (u.uuid || "").toLowerCase().includes(q)) &&
      (f === "all" || (f === "on" ? u.on : !u.on));
  });
  $("usersRows").innerHTML = filtered.map(function(u) {
    return '<tr>' +
      '<td><b>' + esc(u.name) + '</b> <span class="mono" style="font-size:9px;color:var(--muted)">(' + esc(u.id) + ')</span></td>' +
      '<td><span class="tag proto">' + esc(u.protocol || "all") + '</span></td>' +
      '<td class="mono" style="font-size:10px">' + esc((u.uuid || "").slice(0, 14)) + '...</td>' +
      '<td>' + u.quota + ' GB</td>' +
      '<td>' + (Number(u.used) || 0).toFixed(2) + ' GB</td>' +
      '<td>' + u.days + ' روز</td>' +
      '<td><span class="tag ' + (u.on ? 'ok' : 'off') + '">' + (u.on ? 'فعال' : 'غیرفعال') + '</span></td>' +
      '<td style="display:flex;gap:5px">' +
        '<button class="mini cyan" data-act="sub" data-id="' + esc(u.id) + '">🔗 اشتراک</button>' +
        '<button class="mini" data-act="edit-user" data-id="' + esc(u.id) + '">ویرایش</button>' +
        '<button class="mini" data-act="reset-usage" data-id="' + esc(u.id) + '">ریست حجم</button>' +
        '<button class="mini" data-act="toggle-user" data-id="' + esc(u.id) + '">' + (u.on ? 'قطع' : 'وصل') + '</button>' +
        '<button class="mini red" data-act="del-user" data-id="' + esc(u.id) + '">حذف</button>' +
      '</td>' +
    '</tr>';
  }).join("") || '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:20px">کاربری یافت نشد</td></tr>';

  $("globalTcpInput").value = state.tcpProxyEndpoint || "";
  $("serverCards").innerHTML = state.nodes.map(function(n) {
    const effTcp = n.tcpEndpoint || state.tcpProxyEndpoint || "تنظیم نشده";
    return '<div class="node-card">' +
      '<div style="display:flex;justify-content:space-between;align-items:center">' +
        '<div><b>' + esc(n.flag) + ' ' + esc(n.name) + '</b><div class="mono" style="font-size:10px;color:var(--cyan);margin-top:3px">TCP Proxy: ' + esc(effTcp) + '</div></div>' +
        '<span class="tag ' + (n.active ? 'ok' : 'off') + '">' + (n.active ? 'فعال در ساب' : 'مخفی') + '</span>' +
      '</div>' +
      '<div class="mono" style="font-size:10px;color:var(--muted);margin-top:6px">WS Host: ' + esc(n.address === "auto" ? location.hostname : n.address) + ':' + n.port + '</div>' +
      '<div style="display:flex;gap:6px;margin-top:10px">' +
        '<button class="mini" data-act="edit-node" data-id="' + esc(n.id) + '">ویرایش</button>' +
        '<button class="mini" data-act="toggle-node" data-id="' + esc(n.id) + '">' + (n.active ? 'مخفی' : 'نمایش') + '</button>' +
        '<button class="mini red" data-act="del-node" data-id="' + esc(n.id) + '">حذف</button>' +
      '</div>' +
    '</div>';
  }).join("");

  $("shSni").value = state.stealth.sni || location.hostname;
  $("shPath").value = state.stealth.path || "/api/v2/telemetry/sync";
  $("shFp").value = state.stealth.fp || "chrome";
  $("shAdminKey").value = state.adminKey || "";
  $("shScanners").checked = state.blockScanners !== false;
}

async function openSubModal(uid) {
  const u = state.users.find(x => x.id === uid);
  if (!u) return;
  currentSubUser = u;
  const subUrl = location.origin + "/sub/" + u.subToken;
  $("sModalTitle").textContent = "لینک اشتراک چندپروتکله: " + u.name;
  $("subUrlBox").textContent = subUrl;
  drawQrVisual(subUrl);

  try {
    history.pushState({ route: "/price-in/sub/" + u.id }, "", "/price-in/sub/" + u.id);
    $("routeDisplay").textContent = "/price-in/sub/" + u.id;
  } catch (e) {}

  const res = await fetch("/sub/" + u.subToken + "?raw=1");
  const rawTxt = await res.text();
  const lines = rawTxt.split(String.fromCharCode(10)).map(x => x.trim()).filter(Boolean);
  window._subLinks = lines;

  $("singleLinksList").innerHTML = lines.map(function(uri, idx) {
    const hashPart = decodeURIComponent(uri.split("#")[1] || ("Config #" + (idx + 1)));
    return '<div style="display:flex;align-items:center;justify-content:space-between;background:#040a18;padding:7px 10px;border-radius:7px;border:1px solid rgba(0,229,255,0.2)"><span>' + esc(hashPart) + '</span><button class="mini cyan" data-act="copy-single" data-idx="' + idx + '">کپی لینک</button></div>';
  }).join("") || '<div style="color:var(--muted)">ابتدا آدرس TCP Proxy یا نود فعال تنظیم کنید</div>';

  $("subModal").classList.add("show");
}

function openUserModal(u) {
  editingUser = u || null;
  $("uModalTitle").textContent = u ? "ویرایش کاربر" : "افزودن کاربر جدید";
  $("fName").value = u ? u.name : "";
  $("fProto").value = u ? (u.protocol || "all") : "all";
  $("fUuid").value = u ? u.uuid : "";
  $("fQuota").value = u ? u.quota : 100;
  $("fDays").value = u ? u.days : 30;
  $("userModal").classList.add("show");
}

function openNodeModal(n) {
  editingNode = n || null;
  $("nModalTitle").textContent = n ? "ویرایش نود لوکیشن" : "افزودن لوکیشن جدید";
  $("nFlag").value = n ? n.flag : "🇩🇪";
  $("nName").value = n ? n.name : "";
  $("nTcp").value = n ? (n.tcpEndpoint || "") : "";
  $("nAddr").value = n ? n.address : "auto";
  $("nPort").value = n ? n.port : 443;
  $("nodeModal").classList.add("show");
}

document.addEventListener("click", async function(e) {
  if (e.target.closest("[data-close-modal]") || (e.target.classList.contains("modal-bg") && e.target.id !== "authModal")) {
    closeModals();
    return;
  }

  const routeBtn = e.target.closest("[data-route]");
  if (routeBtn) {
    navigateTo(routeBtn.getAttribute("data-route"), true);
    return;
  }

  const actBtn = e.target.closest("[data-act]");
  if (!actBtn) return;
  const act = actBtn.dataset.act, id = actBtn.dataset.id;

  if (act === "sub") {
    openSubModal(id);
  } else if (act === "copy-single") {
    const i = Number(actBtn.dataset.idx);
    if (window._subLinks[i]) copyText(window._subLinks[i]);
  } else if (act === "edit-user") {
    openUserModal(state.users.find(x => x.id === id));
  } else if (act === "reset-usage") {
    const u = state.users.find(x => x.id === id);
    if (u) {
      u.used = 0;
      await pushToServer("Quota Reset", u.name, "Reset");
      toast("حجم مصرفی ریست شد");
    }
  } else if (act === "toggle-user") {
    const u = state.users.find(x => x.id === id);
    if (u) {
      u.on = !u.on;
      await pushToServer("User Status", u.name, u.on ? "Active" : "Blocked");
      toast("وضعیت کاربر تغییر کرد");
    }
  } else if (act === "del-user") {
    state.users = state.users.filter(x => x.id !== id);
    await pushToServer("User Deleted", id, "Removed");
    toast("کاربر حذف شد");
  } else if (act === "edit-node") {
    openNodeModal(state.nodes.find(x => x.id === id));
  } else if (act === "toggle-node") {
    const n = state.nodes.find(x => x.id === id);
    if (n) {
      n.active = !n.active;
      await pushToServer("Node Visibility", n.name, n.active ? "Online" : "Hidden");
    }
  } else if (act === "del-node") {
    state.nodes = state.nodes.filter(x => x.id !== id);
    await pushToServer("Node Removed", id, "Removed");
  }
});

$("copySubBtn").onclick = function() { copyText($("subUrlBox").textContent); };
$("copyRawConfigsBtn").onclick = function() { copyText((window._subLinks || []).join(String.fromCharCode(10))); };

$("saveTcpGlobalBtn").onclick = async function() {
  state.tcpProxyEndpoint = $("globalTcpInput").value.trim();
  await pushToServer("TCP Proxy Updated", state.tcpProxyEndpoint || "Cleared", "TCP");
  toast("آدرس TCP Proxy ذخیره شد ✓");
};

$("saveUserBtn").onclick = async function() {
  const name = $("fName").value.trim();
  const protocol = $("fProto").value;
  const customUuid = $("fUuid").value.trim().toLowerCase();
  const quota = Number($("fQuota").value);
  const days = Number($("fDays").value);
  if (!/^[a-zA-Z0-9_-]{3,28}$/.test(name)) return toast("نام کاربری انگلیسی ۳ تا ۲۸ کاراکتر باشد");
  if (customUuid && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(customUuid)) return toast("فرمت UUID معتبر نیست");
  if (!(quota > 0 && days > 0)) return toast("حجم و روز باید بیشتر از صفر باشند");
  if (editingUser) {
    Object.assign(editingUser, { name, protocol, uuid: customUuid || editingUser.uuid, quota, days });
    closeModals();
    await pushToServer("User Updated", name, "Updated");
  } else {
    state.users.unshift({
      id: "NX-" + Math.floor(10000 + Math.random() * 89999),
      name,
      uuid: customUuid || crypto.randomUUID(),
      subToken: "nx_" + Math.random().toString(36).slice(2, 10),
      protocol,
      quota,
      used: 0,
      days,
      on: true,
      lastSeen: 0
    });
    closeModals();
    await pushToServer("New Multi-Protocol User", name, "Active");
  }
  toast("کاربر ذخیره شد ✓");
};

$("saveNodeBtn").onclick = async function() {
  const flag = $("nFlag").value.trim() || "🌐";
  const name = $("nName").value.trim();
  const tcpEndpoint = $("nTcp").value.trim();
  const address = $("nAddr").value.trim() || "auto";
  const port = Number($("nPort").value) || 443;
  if (!name) return toast("نام لوکیشن الزامی است");
  if (editingNode) Object.assign(editingNode, { flag, name, tcpEndpoint, address, port });
  else state.nodes.push({ id: "node-" + Date.now().toString(36), flag, name, code: name.slice(0, 2).toUpperCase(), x: 480 + Math.floor(Math.random() * 140), y: 90 + Math.floor(Math.random() * 110), tcpEndpoint, address, port, sni: "", ping: 42, load: 24, active: true });
  closeModals();
  await pushToServer("Node Saved", name, "Online");
  toast("نود ذخیره شد");
};

$("saveShieldBtn").onclick = async function() {
  state.stealth.sni = $("shSni").value.trim();
  state.stealth.path = $("shPath").value.trim() || "/api/v2/telemetry/sync";
  state.stealth.fp = $("shFp").value;
  state.blockScanners = $("shScanners").checked;
  const newKey = $("shAdminKey").value.trim();
  state.adminKey = newKey;
  savedAdminKey = newKey;
  try { localStorage.setItem("nexus_admin_key", newKey); } catch(e) {}
  await pushToServer("Shield Updated", "تنظیمات استتار ذخیره شد", "Protected");
  toast("تنظیمات ذخیره شد ✓");
};

$("authUnlockBtn").onclick = async function() {
  savedAdminKey = $("authPassInput").value.trim();
  try { localStorage.setItem("nexus_admin_key", savedAdminKey); } catch(e) {}
  $("authModal").classList.remove("show");
  await loadFromServer();
};

$("add").onclick = $("quickAdd").onclick = $("dockQuickAdd").onclick = function() { openUserModal(null); };
$("addNodeBtn").onclick = function() { openNodeModal(null); };
$("search").oninput = renderAll;
$("statusFilter").onchange = renderAll;
$("syncBtn").onclick = loadFromServer;

$("exportJsonBtn").onclick = function() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(state, null, 2)], { type: "application/json" }));
  a.download = "nexus-tcp-backup.json";
  a.click();
};
$("resetKvBtn").onclick = async function() {
  await fetch("/api/reset", { method: "POST", headers: { "X-Admin-Key": savedAdminKey } });
  await loadFromServer();
  toast("تنظیمات بازنشانی شد");
};

setInterval(function() { $("dockTime").textContent = new Date().toTimeString().slice(0, 8); }, 1000);
window.addEventListener("resize", drawWaveChart);

navigateTo(location.pathname, false);
loadFromServer();
</script>
</body>
</html>`;

function panelHtml(host) {
  const safeHost = String(host || "").split(":")[0].replace(/[^a-zA-Z0-9.-]/g, "");
  return PANEL_TEMPLATE
    .replace(/__TCP_PORT__/g, String(TCP_PORT))
    .replace(/__SAFE_HOST__/g, safeHost);
}

// --- HTTP Server ---
const httpServer = http.createServer(async (req, res) => {
  const host = req.headers.host || "localhost";
  const parsedUrl = new URL(req.url, `http://${host}`);
  const ua = req.headers["user-agent"] || "";

  if (parsedUrl.pathname.startsWith("/sub/")) {
    const token = decodeURIComponent(parsedUrl.pathname.slice(5)).trim();
    const user = state.users.find(u => u.subToken === token || u.id === token);
    if (!isUserAllowed(user)) {
      res.writeHead(403, { "Cache-Control": "no-store" });
      res.end("");
      return;
    }
    const links = buildUserLinks(user, state.nodes, state.stealth, state.tcpProxyEndpoint, host);
    const joined = links.join("\n");
    const payload = parsedUrl.searchParams.get("raw") === "1"
      ? joined
      : Buffer.from(joined, "utf8").toString("base64");
    const totalBytes = Math.round(user.quota * 1073741824);
    const usedBytes = Math.round(user.used * 1073741824);
    const expireTs = Math.floor(Date.now() / 1000) + (user.days * 86400);

    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "Profile-Title": "NEXUS TCP Multi-Protocol",
      "Subscription-Userinfo": `upload=0; download=${usedBytes}; total=${totalBytes}; expire=${expireTs}`
    });
    res.end(payload);
    return;
  }

  if (parsedUrl.pathname.startsWith("/api/")) {
    const reqKey = req.headers["x-admin-key"] || "";
    if (state.adminKey && reqKey !== state.adminKey) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    if (parsedUrl.pathname === "/api/state" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify(state));
      return;
    }

    if (parsedUrl.pathname === "/api/state" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try {
        state = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        persistState(true);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      } catch (e) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid JSON" }));
      }
      return;
    }

    if (parsedUrl.pathname === "/api/reset" && req.method === "POST") {
      state = JSON.parse(JSON.stringify(DEFAULT_STATE));
      persistState(true);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
  }

  if (state.blockScanners !== false && SCANNER_RE.test(ua)) {
    return proxyHCaptcha(req, res, parsedUrl);
  }

  if (parsedUrl.pathname === "/price-in" || parsedUrl.pathname.startsWith("/price-in/")) {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow"
    });
    res.end(panelHtml(host));
    return;
  }

  return proxyHCaptcha(req, res, parsedUrl);
});

httpServer.on("upgrade", (req, socket, head) => {
  const host = req.headers.host || "localhost";
  const parsedUrl = new URL(req.url, `http://${host}`);
  const configuredPath = (state.stealth.path || "/api/v2/telemetry/sync").split("?")[0];

  if (parsedUrl.pathname === configuredPath || parsedUrl.pathname.startsWith(configuredPath)) {
    handleWebSocketUpgrade(req, socket, head);
  } else {
    socket.destroy();
  }
});

// هندلرهای ضد کرش برای پورت‌ها
rawTcpServer.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    console.error(`[TCP] Port ${TCP_PORT} is already in use (EADDRINUSE). Change TCP_PORT in Railway Variables (e.g. 9443).`);
    return;
  }
  console.error("[TCP Server Error]", err.message);
});

httpServer.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    console.error(`[HTTP] Port ${HTTP_PORT} is already in use (EADDRINUSE).`);
    return;
  }
  console.error("[HTTP Server Error]", err.message);
});

rawTcpServer.listen(TCP_PORT, "0.0.0.0", () => {
  console.log(`NEXUS Raw TCP Proxy Engine listening on 0.0.0.0:${TCP_PORT} (VLESS / Trojan / Shadowsocks)`);
});

httpServer.listen(HTTP_PORT, "0.0.0.0", () => {
  console.log(`NEXUS HTTP/WS & /price-in/* Router listening on 0.0.0.0:${HTTP_PORT}`);
});
