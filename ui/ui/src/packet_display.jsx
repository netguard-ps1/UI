import React, { useEffect, useState } from "react";
import { io } from "socket.io-client";

const socket = io("http://localhost:4000"); // backend server

const PacketList = () => {
  const [packetGroups, setPacketGroups] = useState({});

  useEffect(() => {
    // Fetch initial grouped packets
    fetch("http://localhost:4000/packets")
      .then((res) => res.json())
      .then((data) => setPacketGroups(data))
      .catch((err) => console.error("Error fetching packets:", err));

    // Listen for live packets
    socket.on("packet", (pktInfo) => {
      setPacketGroups((prevGroups) => {
        const newGroups = { ...prevGroups };
        if (!newGroups[pktInfo.srcIP]) newGroups[pktInfo.srcIP] = [];
        newGroups[pktInfo.srcIP] = [...newGroups[pktInfo.srcIP], pktInfo];
        return newGroups;
      });
    });

    return () => {
      socket.off("packet"); // cleanup on unmount
    };
  }, []);

  return (
    <div className="container mt-4">
      <h2>Live Packet Capture (Grouped by Client)</h2>

      <a href="http://localhost:4000/download" target="_blank" rel="noreferrer">
        <button className="btn btn-primary my-3">Download Capture (.pcap)</button>
      </a>

      <div className="row">
        {Object.keys(packetGroups).map((ip) => {
          const clientPackets = packetGroups[ip];
          const totalPackets = clientPackets.length;
          const totalLength = clientPackets.reduce(
            (sum, pkt) => sum + pkt.length,
            0
          );

          return (
            <div className="col-12 mb-4" key={ip}>
              <div className="card shadow-sm">
                <div className="card-body">
                  <h5 className="card-title">Client: {ip}</h5>
                  <p className="card-text">
                    <strong>Total Packets:</strong> {totalPackets} <br />
                    <strong>Total Length:</strong> {totalLength} bytes
                  </p>
                  <div style={{ maxHeight: "300px", overflowY: "auto" }}>
                    <table className="table table-striped table-bordered table-sm">
                      <thead className="table-dark">
                        <tr>
                          <th>Time</th>
                          <th>Relative (ms)</th>
                          <th>Δ Time (ms)</th>
                          <th>Dst IP</th>
                          <th>Protocol</th>
                          <th>Len</th>
                          <th>Prediction</th>
                        </tr>
                      </thead>
                      <tbody>
                        {clientPackets.slice(-50).map((packet, index) => (
                          <tr key={index}>
                            <td>{packet.time}</td>
                            <td>
                              {packet.relativeTime
                                ? packet.relativeTime.toFixed(2)
                                : "-"}
                            </td>
                            <td>
                              {packet.deltaTime !== null
                                ? packet.deltaTime.toFixed(2)
                                : "-"}
                            </td>
                            <td>{packet.dstIP}</td>
                            <td>{packet.protocol}</td>
                            <td>{packet.length}</td>
                            <td>{packet.prediction}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default PacketList;