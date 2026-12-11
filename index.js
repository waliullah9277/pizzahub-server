import dns from "node:dns";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { MongoClient } from "mongodb";
import multer from "multer";

import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { toNodeHandler } from "better-auth/node";
import { jwt } from "better-auth/plugins";
import { APIError } from "better-auth/api";

dns.setServers(["8.8.8.8", "8.8.4.4"]);

dotenv.config();

// Initialize Express
const app = express();
const port = process.env.PORT || 5000;

// CORS Middleware
app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  }),
);

// Multer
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

  // Better Auth Configuration
  const auth = betterAuth({
    baseURL: process.env.BETTER_AUTH_URL,
    secret: process.env.BETTER_AUTH_SECRET,

    database: mongodbAdapter(db, {
      client,
    }),

    trustedOrigins: ["http://localhost:3000"],

    emailAndPassword: {
      enabled: true,
      minPasswordLength: 6,
      maxPasswordLength: 128,
    },

    // User Information
    user: {
      modelName: "users",

      additionalFields: {
        role: {
          type: "string",
          required: false,
          defaultValue: "customer",
          input: true,
        },

        businessName: {
          type: "string",
          required: false,
        },

        isBlocked: {
          type: "boolean",
          required: false,
          defaultValue: false,
          input: false,
        },

        subscriptionPlan: {
          type: "string",
          required: false,
          input: false,
        },

        subscriptionExpiresAt: {
          type: "date",
          required: false,
          input: false,
        },
      },
    },

    // Validate User Information
    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            const role = user.role || "customer";

            if (!["customer", "vendor"].includes(role)) {
              throw new APIError("BAD_REQUEST", {
                message: "Invalid user role.",
              });
            }

            if (role === "vendor" && !user.businessName?.trim()) {
              throw new APIError("BAD_REQUEST", {
                message: "Business name is required for vendors.",
              });
            }

            const data = {
              ...user,
              role,
            };

            if (role === "vendor") {
              data.businessName = user.businessName.trim();
              data.subscriptionPlan = "free";
            } else {
              delete data.businessName;
              delete data.subscriptionPlan;
              delete data.subscriptionExpiresAt;
            }

            return { data };
          },
        },

        update: {
          before: async (user) => {
            // Users cannot change their own role
            if (user.role !== undefined) {
              return false;
            }

            return {
              data: user,
            };
          },
        },
      },
    },

    // JWT Plugin
    plugins: [jwt()],
  });

  // Better Auth Route (Express 5)
  // Must be before express.json()
  app.all("/api/auth/*splat", toNodeHandler(auth));

  // JSON Middleware
  app.use(express.json());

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
