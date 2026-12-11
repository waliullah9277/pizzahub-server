import dns from "node:dns";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { MongoClient } from "mongodb";

dns.setServers(["8.8.8.8", "8.8.4.4"]);

dotenv.config();

// Initialize Express
const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  }),
);

app.use(express.json());

// MongoDB Connection
const client = new MongoClient(process.env.MONGODB_URI);

try {
  await client.connect();

  console.log("MongoDB Connected Successfully!");

  const db = client.db("pizzahub");

  // Collections
  const usersCollection = db.collection("users");
  const menuCollection = db.collection("menuItems");
  const ordersCollection = db.collection("orders");
  const transactionsCollection = db.collection("transactions");

  // Test Route
  app.get("/", (req, res) => {
    res.send("PizzaHub Server is Running!");
  });



  // Start Server
  app.listen(port, () => {
    console.log(`PizzaHub Server running on port ${port}`);
  });
} catch (error) {
  console.error("Server Connection Error:", error);
}
