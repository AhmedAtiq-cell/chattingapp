import express from "express";
import http from "http";
import { Server } from "socket.io";
const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"],
        credentials: true,
    },
    maxHttpBufferSize: 1e7,
});
io.on("connection", (socket) => {
    console.log("A user connected.", socket.id);
    socket.on("join", (roomId) => {
        socket.join(roomId);
    });
    socket.on("leave", (roomId) => {
        socket.leave(roomId);
    });
    socket.on("send", (packet) => {
        io.to(packet.room).emit("message", packet);
    });
});
server.listen(5050, () => {
    console.log("Server is running on Port 5050.");
});