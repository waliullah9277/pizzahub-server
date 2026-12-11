import dns from "node:dns";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { MongoClient, ObjectId } from "mongodb";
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

  // Authentication Middleware
  const verifyUser = async (req, res, next) => {
    try {
      const session = await auth.api.getSession({
        headers: req.headers,
      });

      if (!session) {
        return res.status(401).send({
          success: false,
          message: "Please login first.",
        });
      }

      if (session.user.isBlocked) {
        return res.status(403).send({
          success: false,
          message: "Your account has been blocked.",
        });
      }

      req.user = session.user;

      next();
    } catch (error) {
      console.error("Authentication Error:", error);

      return res.status(401).send({
        success: false,
        message: "Authentication failed.",
      });
    }
  };

  // Vendor Authorization Middleware
  const verifyVendor = (req, res, next) => {
    if (req.user.role !== "vendor") {
      return res.status(403).send({
        success: false,
        message: "Only vendors can perform this action.",
      });
    }

    next();
  };

  // Verify Admin Role
  const verifyAdmin = (req, res, next) => {
    if (req.user.role !== "admin") {
      return res.status(403).send({
        success: false,
        message: "Only admins can perform this action.",
      });
    }

    next();
  };

  // Test Route
  app.get("/", (req, res) => {
    res.send("PizzaHub Server is Running!");
  });

  app.post("/menu", verifyUser, verifyVendor, async (req, res) => {
    try {
      const { itemName, category, description, price, location, images } =
        req.body;

      // Validate required fields
      if (
        !itemName?.trim() ||
        !category?.trim() ||
        !description?.trim() ||
        !location?.trim() ||
        !price ||
        !Array.isArray(images) ||
        images.length === 0
      ) {
        return res.status(400).send({
          success: false,
          message: "Please provide all required information.",
        });
      }

      // Validate price
      const numericPrice = Number(price);

      if (!Number.isFinite(numericPrice) || numericPrice <= 0) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid price.",
        });
      }

      // Validate image URLs
      const validImages = images.every((image) => {
        try {
          const url = new URL(image);
          return url.protocol === "https:";
        } catch {
          return false;
        }
      });

      if (!validImages) {
        return res.status(400).send({
          success: false,
          message: "Please provide valid image URLs.",
        });
      }

      // Check Free Plan limit
      const subscriptionPlan = req.user.subscriptionPlan || "free";

      if (subscriptionPlan !== "premium") {
        const activeItems = await menuCollection.countDocuments({
          vendorId: req.user.id,
          availability: "active",
        });

        if (activeItems >= 3) {
          return res.status(403).send({
            success: false,
            message:
              "Free plan allows only 3 active menu items. Upgrade to Premium.",
          });
        }
      }

      // Create menu item
      const newMenuItem = {
        vendorId: req.user.id,
        vendorName: req.user.businessName,
        itemName: itemName.trim(),
        category: category.trim(),
        description: description.trim(),
        price: numericPrice,
        location: location.trim(),
        images,
        status: "pending",
        availability: "active",
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await menuCollection.insertOne(newMenuItem);

      res.status(201).send({
        success: true,
        message: "Pizza added successfully! Waiting for admin approval.",
        insertedId: result.insertedId,
      });
    } catch (error) {
      console.error("Create Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to add pizza.",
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

  // Get Vendor's Own Menu Items
  app.get("/menu/my-items", verifyUser, verifyVendor, async (req, res) => {
    try {
      const menuItems = await menuCollection
        .find({ vendorId: req.user.id })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        total: menuItems.length,
        menuItems,
      });
    } catch (error) {
      console.error("Get Vendor Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch your menu items.",
      });
    }
  });

  // Get All Menu Items for Admin
  app.get("/admin/menu", verifyUser, verifyAdmin, async (req, res) => {
    try {
      const menuItems = await menuCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        total: menuItems.length,
        menuItems,
      });
    } catch (error) {
      console.error("Admin Get Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch menu items.",
      });
    }
  });

  // Approve or Reject Menu Item
  app.patch(
    "/admin/menu/:id/status",
    verifyUser,
    verifyAdmin,
    async (req, res) => {
      try {
        const { id } = req.params;
        const { status } = req.body;

        // Validate MongoDB ObjectId
        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item ID.",
          });
        }

        // Validate status
        if (!["approved", "rejected"].includes(status)) {
          return res.status(400).send({
            success: false,
            message: "Status must be approved or rejected.",
          });
        }

        // Update menu item status
        const result = await menuCollection.updateOne(
          {
            _id: new ObjectId(id),
            status: "pending",
          },
          {
            $set: {
              status: status,
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({
            success: false,
            message: "Pending menu item not found.",
          });
        }

        res.status(200).send({
          success: true,
          message: `Menu item ${status} successfully.`,
        });
      } catch (error) {
        console.error("Update Menu Status Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to update menu item status.",
        });
      }
    },
  );

  // Get All Approved and Active Menu Items
  app.get("/menu", async (req, res) => {
    try {
      const menuItems = await menuCollection
        .find({
          status: "approved",
          availability: "active",
        })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        total: menuItems.length,
        menuItems,
      });
    } catch (error) {
      console.error("Get All Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch menu items.",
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
