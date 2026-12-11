import dns from "node:dns";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { MongoClient } from "mongodb";
import multer from "multer";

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

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024,
  },
});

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

  // Create Menu Item
  app.post("/menu", async (req, res) => {
    try {
      const menuItem = {
        ...req.body,
        status: "pending",
        createdAt: new Date(),
      };

      const result = await menuCollection.insertOne(menuItem);

      res.status(201).send({
        success: true,
        message: "Pizza added successfully!",
        insertedId: result.insertedId,
      });
    } catch (error) {
      console.error("Create Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to add pizza",
      });
    }
  });

  // Upload Image to ImgBB
  app.post("/menu/upload-image", upload.single("image"), async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).send({
          success: false,
          message: "Please select an image",
        });
      }

      if (!req.file.mimetype.startsWith("image/")) {
        return res.status(400).send({
          success: false,
          message: "Only image files are allowed",
        });
      }

      const formData = new FormData();

      const imageBlob = new Blob([req.file.buffer], {
        type: req.file.mimetype,
      });

      formData.append("image", imageBlob, req.file.originalname);

      const response = await fetch(
        `https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`,
        {
          method: "POST",
          body: formData,
        },
      );

      const result = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(result.error?.message || "ImgBB upload failed");
      }

      res.status(200).send({
        success: true,
        message: "Image uploaded successfully!",
        imageUrl: result.data.display_url,
      });
    } catch (error) {
      console.error("Image Upload Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to upload image",
      });
    }
  });

  // Start Server
  app.listen(port, () => {
    console.log(`PizzaHub Server running on port ${port}`);
  });
} catch (error) {
  console.error("Server Connection Error:", error);
}
