// ================== IMPORTS ==================
const express = require("express");
const http = require("http");
const socketIo = require("socket.io");
const Cap = require("cap").Cap;
const decoders = require("cap").decoders;
const PROTOCOL = decoders.PROTOCOL;
const PcapWriter = require("node-pcap-writer");
const axios = require("axios");

// ================== SERVER SETUP ==================
const app = express();
const server = http.createServer(app);
const io = socketIo(server, { cors: { origin: "*" } });

// ================== PACKET CAPTURE SETUP ==================
const c = new Cap();
const device = Cap.findDevice("172.20.10.2"); // ⚠️ replace with your machine’s IP/interface
const filter = "ip"; // capture all IP packets
const bufSize = 10 * 1024 * 1024;
const buffer = Buffer.alloc(65535);

const packets = [];
const packetGroups = {}; // group packets by source IP

// pcap writer (WIFI/monitor link type = 127)
const writer = new PcapWriter("./capture.pcap", 65535, 127);

// Timing
let captureStartTime = null;
let lastPacketTime = null;

// ================== CAPTURE START ==================
const linkType = c.open(device, filter, bufSize, buffer);

c.on("packet", async (nbytes, trunc) => {
  try {
    const ret = decoders.Ethernet(buffer);

    if (ret.info.type === PROTOCOL.ETHERNET.IPV4) {
      const ip = decoders.IPV4(buffer, ret.offset);
      const srcIP = ip.info.srcaddr;
      const dstIP = ip.info.dstaddr;
      const protocol = ip.info.protocol;
      const length = ip.info.totallen;

      // Timing info
      const now = process.hrtime.bigint();
      if (!captureStartTime) captureStartTime = now;

      let deltaTime = null;
      if (lastPacketTime !== null)
        deltaTime = Number(now - lastPacketTime) / 1e6; // ms
      lastPacketTime = now;

      const relativeTime = Number(now - captureStartTime) / 1e6; // ms

      // Packet info
      const rawHex = buffer.slice(0, nbytes).toString("hex");
      const pktInfo = {
        time: new Date().toISOString(),
        relativeTime,
        deltaTime,
        length,
        srcIP,
        dstIP,
        protocol,
        rawHex,
      };

      // ================== SEND TO FLASK MODEL ==================
      try {
        const res = await axios.post("http://localhost:5000/predict_packet", {
          rawHex,
        });
        console.log(res.data.prediction);
        pktInfo.prediction = res.data.prediction || "benign";
        pktInfo.class_id = res.data.class_id ?? -1;
      } catch (modelErr) {
        console.error("Model error:", modelErr.message);
        pktInfo.prediction = "Model error";
      }

      // ================== EMIT TO FRONTEND ==================
      io.emit("packet", pktInfo);

      // Store locally
      packets.push(pktInfo);
      if (!packetGroups[srcIP]) packetGroups[srcIP] = [];
      packetGroups[srcIP].push(pktInfo);

      // Save raw packet to pcap file
      writer.writePacket(buffer.slice(0, nbytes));

      // Optional: log in terminal
      console.log(
        `[${pktInfo.prediction}] ${srcIP} → ${dstIP} | ${length} bytes | Proto ${protocol}`
      );
    }
  } catch (err) {
    console.error("Packet decode error:", err.message);
  }
});

// ================== EXPRESS ROUTES ==================
app.get("/packets", (req, res) => res.json(packetGroups));

app.get("/download", (req, res) => {
  res.download("./capture.pcap");
});

// ================== START SERVER ==================
const PORT = 4000;
server.listen(PORT, "0.0.0.0", () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
  console.log("📡 Waiting for packets...");
});
