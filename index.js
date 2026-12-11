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

  const verifyCustomer = (req, res, next) => {
    if (req.user.role !== "customer") {
      return res.status(403).send({
        success: false,
        message: "Only customers can perform this action.",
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

  app.patch("/menu/:id", verifyUser, verifyVendor, async (req, res) => {
    try {
      const { id } = req.params;

      const { itemName, category, description, price, location, images } =
        req.body;

      // Validate menu item ID
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      // Validate required fields
      if (
        !itemName?.trim() ||
        !category?.trim() ||
        !description?.trim() ||
        !location?.trim() ||
        price === undefined ||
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

      // Update only vendor's own menu item
      const result = await menuCollection.updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user.id,
        },
        {
          $set: {
            itemName: itemName.trim(),
            category: category.trim(),
            description: description.trim(),
            price: numericPrice,
            location: location.trim(),
            images,
            status: "pending",
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        return res.status(404).send({
          success: false,
          message: "Menu item not found or you don't have permission.",
        });
      }

      res.status(200).send({
        success: true,
        message: "Menu item updated successfully. Waiting for admin approval.",
      });
    } catch (error) {
      console.error("Update Menu Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to update menu item.",
      });
    }
  });

  app.delete("/menu/:id", verifyUser, verifyVendor, async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const result = await menuCollection.deleteOne({
        _id: new ObjectId(id),
        vendorId: req.user.id,
      });

      if (result.deletedCount === 0) {
        return res.status(404).send({
          success: false,
          message:
            "Menu item not found or you do not have permission to delete it.",
        });
      }

      res.status(200).send({
        success: true,
        message: "Menu item deleted successfully.",
      });
    } catch (error) {
      console.error("Delete Menu Item Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to delete menu item.",
      });
    }
  });

  // Update Menu Item Availability
  app.patch(
    "/menu/:id/availability",
    verifyUser,
    verifyVendor,
    async (req, res) => {
      try {
        const { id } = req.params;
        const { availability } = req.body;

        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item ID.",
          });
        }

        if (!["active", "inactive"].includes(availability)) {
          return res.status(400).send({
            success: false,
            message: "Invalid availability status.",
          });
        }

        const result = await menuCollection.updateOne(
          {
            _id: new ObjectId(id),
            vendorId: req.user.id,
            status: "approved",
          },
          {
            $set: {
              availability,
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({
            success: false,
            message: "Approved menu item not found.",
          });
        }

        res.status(200).send({
          success: true,
          message: `Menu item is now ${availability}.`,
        });
      } catch (error) {
        console.error("Update Availability Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to update availability.",
        });
      }
    },
  );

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

  app.get("/menu/:id", verifyUser, async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const menuItem = await menuCollection.findOne({
        _id: new ObjectId(id),
        status: "approved",
        availability: "active",
      });

      if (!menuItem) {
        return res.status(404).send({
          success: false,
          message: "Pizza not found.",
        });
      }

      const ratings = menuItem.ratings || [];
      const totalRatings = ratings.length;

      const totalScore = ratings.reduce(
        (total, item) => total + item.rating,
        0,
      );

      const averageRating = totalRatings > 0 ? totalScore / totalRatings : 0;

      const starDistribution = {
        5: ratings.filter((item) => item.rating === 5).length,
        4: ratings.filter((item) => item.rating === 4).length,
        3: ratings.filter((item) => item.rating === 3).length,
        2: ratings.filter((item) => item.rating === 2).length,
        1: ratings.filter((item) => item.rating === 1).length,
      };

      const userRating =
        ratings.find((item) => item.customerId === req.user.id) || null;

      // Newest reviews first
      const sortedRatings = [...ratings].sort(
        (a, b) => new Date(b.updatedAt) - new Date(a.updatedAt),
      );

      res.status(200).send({
        success: true,
        menuItem,
        ratingSummary: {
          averageRating: Number(averageRating.toFixed(1)),
          totalRatings,
          userRating,
          starDistribution,
        },
        reviews: sortedRatings,
      });
    } catch (error) {
      console.error("Get Menu Details Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch pizza details.",
      });
    }
  });

  app.post("/menu/:id/rating", verifyUser, verifyCustomer, async (req, res) => {
    try {
      const { id } = req.params;
      const { rating, review } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const numericRating = Number(rating);
      const reviewText = typeof review === "string" ? review.trim() : "";

      if (
        !Number.isInteger(numericRating) ||
        numericRating < 1 ||
        numericRating > 5
      ) {
        return res.status(400).send({
          success: false,
          message: "Rating must be between 1 and 5.",
        });
      }

      if (!reviewText) {
        return res.status(400).send({
          success: false,
          message: "Please write your review.",
        });
      }

      if (reviewText.length > 500) {
        return res.status(400).send({
          success: false,
          message: "Review cannot exceed 500 characters.",
        });
      }

      const menuItem = await menuCollection.findOne({
        _id: new ObjectId(id),
        status: "approved",
        availability: "active",
      });

      if (!menuItem) {
        return res.status(404).send({
          success: false,
          message: "Pizza not found.",
        });
      }

      const newRating = {
        customerId: req.user.id,
        customerName: req.user.name,
        rating: numericRating,
        review: reviewText,
        updatedAt: new Date(),
      };

      await menuCollection.updateOne(
        {
          _id: new ObjectId(id),
          status: "approved",
          availability: "active",
        },
        [
          {
            $set: {
              ratings: {
                $concatArrays: [
                  {
                    $filter: {
                      input: { $ifNull: ["$ratings", []] },
                      as: "existingRating",
                      cond: {
                        $ne: ["$$existingRating.customerId", req.user.id],
                      },
                    },
                  },
                  [newRating],
                ],
              },
            },
          },
        ],
      );

      res.status(200).send({
        success: true,
        message: "Your review has been submitted successfully.",
      });
    } catch (error) {
      console.error("Submit Review Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to submit your review.",
      });
    }
  });

  app.post("/orders", verifyUser, verifyCustomer, async (req, res) => {
    try {
      const { itemId, deliveryDate, deliveryAddress, message } = req.body;

      // Required field validation
      if (!itemId || !deliveryDate || !deliveryAddress?.trim()) {
        return res.status(400).send({
          success: false,
          message: "Please provide all required information.",
        });
      }

      // Validate MongoDB ObjectId
      if (!ObjectId.isValid(itemId)) {
        return res.status(400).send({
          success: false,
          message: "Invalid pizza ID.",
        });
      }

      // Validate delivery date format
      if (
        !/^\d{4}-\d{2}-\d{2}$/.test(deliveryDate) ||
        new Date(`${deliveryDate}T00:00:00.000Z`).toISOString().slice(0, 10) !==
          deliveryDate
      ) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid delivery date.",
        });
      }

      // Validate delivery address
      if (deliveryAddress.trim().length < 10) {
        return res.status(400).send({
          success: false,
          message: "Delivery address must be at least 10 characters.",
        });
      }

      // Validate optional message
      if (message && message.trim().length > 500) {
        return res.status(400).send({
          success: false,
          message: "Message cannot exceed 500 characters.",
        });
      }

      // Find requested pizza
      const menuItem = await menuCollection.findOne({
        _id: new ObjectId(itemId),
        status: "approved",
        availability: "active",
      });

      if (!menuItem) {
        return res.status(404).send({
          success: false,
          message: "Pizza is not available for ordering.",
        });
      }

      // Prevent vendor from ordering own pizza
      if (menuItem.vendorId === req.user.id) {
        return res.status(403).send({
          success: false,
          message: "You cannot order your own pizza.",
        });
      }

      // Prevent duplicate active orders
      const existingOrder = await ordersCollection.findOne({
        itemId: new ObjectId(itemId),
        customerId: req.user.id,
        deliveryDate,
        status: { $in: ["pending", "accepted"] },
      });

      if (existingOrder) {
        return res.status(409).send({
          success: false,
          message:
            "You already have an active order for this pizza on this date.",
        });
      }

      // Create new order
      const newOrder = {
        itemId: new ObjectId(itemId),
        vendorId: menuItem.vendorId,
        customerId: req.user.id,
        deliveryDate,
        deliveryAddress: deliveryAddress.trim(),
        message: message?.trim() || "",
        status: "pending",
        createdAt: new Date(),
      };

      const result = await ordersCollection.insertOne(newOrder);

      res.status(201).send({
        success: true,
        message: "Your order has been placed successfully!",
        insertedId: result.insertedId,
      });
    } catch (error) {
      console.error("Create Order Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to place your order.",
      });
    }
  });

  app.get("/orders/my-orders", verifyUser, verifyCustomer, async (req, res) => {
    try {
      // Find orders placed by the logged-in customer
      const orders = await ordersCollection
        .find({ customerId: req.user.id })
        .sort({ createdAt: -1 })
        .toArray();

      // Attach pizza information to each order
      const ordersWithDetails = await Promise.all(
        orders.map(async (order) => {
          const menuItem = await menuCollection.findOne({
            _id: order.itemId,
          });

          return {
            ...order,
            menuItem: menuItem
              ? {
                  itemName: menuItem.itemName,
                  images: menuItem.images,
                  price: menuItem.price,
                  category: menuItem.category,
                  location: menuItem.location,
                  vendorName: menuItem.vendorName,
                }
              : null,
          };
        }),
      );

      res.status(200).send({
        success: true,
        orders: ordersWithDetails,
      });
    } catch (error) {
      console.error("Get Customer Orders Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to retrieve your orders.",
      });
    }
  });

  app.patch(
    "/orders/:id/cancel",
    verifyUser,
    verifyCustomer,
    async (req, res) => {
      try {
        const { id } = req.params;

        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid order ID.",
          });
        }

        const result = await ordersCollection.updateOne(
          {
            _id: new ObjectId(id),
            customerId: req.user.id,
            status: "pending",
          },
          {
            $set: {
              status: "cancelled",
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({
            success: false,
            message: "Order not found or cannot be cancelled.",
          });
        }

        res.send({
          success: true,
          message: "Your order has been cancelled successfully.",
        });
      } catch (error) {
        console.error("Cancel Order Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to cancel your order.",
        });
      }
    },
  );

  app.get("/vendor/orders", verifyUser, verifyVendor, async (req, res) => {
    try {
      const orders = await ordersCollection
        .find({ vendorId: req.user.id })
        .sort({ createdAt: -1 })
        .toArray();

      const ordersWithDetails = await Promise.all(
        orders.map(async (order) => {
          const menuItem = await menuCollection.findOne({
            _id: order.itemId,
          });

          const customer = await usersCollection.findOne({
            _id: new ObjectId(order.customerId),
          });

          return {
            ...order,
            menuItem: menuItem
              ? {
                  itemName: menuItem.itemName,
                  images: menuItem.images,
                  price: menuItem.price,
                  category: menuItem.category,
                }
              : null,
            customer: customer
              ? {
                  name: customer.name,
                  email: customer.email,
                  image: customer.image,
                }
              : null,
          };
        }),
      );

      res.status(200).send({
        success: true,
        orders: ordersWithDetails,
      });
    } catch (error) {
      console.error("Get Vendor Orders Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to retrieve vendor orders.",
      });
    }
  });

  app.patch(
    "/vendor/orders/:id/status",
    verifyUser,
    verifyVendor,
    async (req, res) => {
      try {
        const { id } = req.params;
        const { status } = req.body;

        // Validate Order ID
        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid order ID.",
          });
        }

        // Only accept or reject is allowed
        if (!["accepted", "rejected"].includes(status)) {
          return res.status(400).send({
            success: false,
            message: "Invalid order status.",
          });
        }

        // Update only the vendor's pending order
        const result = await ordersCollection.updateOne(
          {
            _id: new ObjectId(id),
            vendorId: req.user.id,
            status: "pending",
          },
          {
            $set: {
              status,
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({
            success: false,
            message: "Order not found or already processed.",
          });
        }

        res.status(200).send({
          success: true,
          message: `Order ${status} successfully.`,
        });
      } catch (error) {
        console.error("Update Order Status Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to update order status.",
        });
      }
    },
  );

  app.get(
    "/vendor/dashboard/stats",
    verifyUser,
    verifyVendor,
    async (req, res) => {
      try {
        const vendorId = req.user.id;

        // Get vendor's menu statistics
        const totalMenuItems = await menuCollection.countDocuments({
          vendorId,
        });

        const activeMenuItems = await menuCollection.countDocuments({
          vendorId,
          status: "approved",
        });

        // Get vendor's order statistics
        const totalOrders = await ordersCollection.countDocuments({
          vendorId,
        });

        const pendingOrders = await ordersCollection.countDocuments({
          vendorId,
          status: "pending",
        });

        const acceptedOrders = await ordersCollection.countDocuments({
          vendorId,
          status: "accepted",
        });

        const rejectedOrders = await ordersCollection.countDocuments({
          vendorId,
          status: "rejected",
        });

        // Get vendor subscription information
        const vendor = ObjectId.isValid(vendorId)
          ? await usersCollection.findOne({
              _id: new ObjectId(vendorId),
            })
          : null;

        // Get latest 5 customer orders
        const recentOrders = await ordersCollection
          .find({ vendorId })
          .sort({ createdAt: -1 })
          .limit(5)
          .toArray();

        // Attach pizza and customer information
        const ordersWithDetails = await Promise.all(
          recentOrders.map(async (order) => {
            const menuItem = await menuCollection.findOne({
              _id: order.itemId,
            });

            const customer = ObjectId.isValid(order.customerId)
              ? await usersCollection.findOne({
                  _id: new ObjectId(order.customerId),
                })
              : null;

            return {
              ...order,
              menuItem: menuItem
                ? {
                    itemName: menuItem.itemName,
                    images: menuItem.images,
                    price: menuItem.price,
                    category: menuItem.category,
                  }
                : null,
              customer: customer
                ? {
                    name: customer.name,
                    email: customer.email,
                    image: customer.image,
                  }
                : null,
            };
          }),
        );

        res.status(200).send({
          success: true,
          stats: {
            totalMenuItems,
            activeMenuItems,
            totalOrders,
            pendingOrders,
            acceptedOrders,
            rejectedOrders,
            subscriptionPlan: vendor?.subscriptionPlan || "free",
          },
          recentOrders: ordersWithDetails,
        });
      } catch (error) {
        console.error("Get Vendor Dashboard Stats Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to retrieve vendor dashboard statistics.",
        });
      }
    },
  );

  // Start Server
  app.listen(port, () => {
    console.log(`PizzaHub Server running on port ${port}`);
  });
} catch (error) {
  console.error("Server Connection Error:", error);
}
