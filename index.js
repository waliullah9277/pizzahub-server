import dns from "node:dns";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { MongoClient, ObjectId } from "mongodb";
import multer from "multer";

import { createRemoteJWKSet, jwtVerify } from "jose";

import Stripe from "stripe";

dns.setServers(["8.8.8.8", "8.8.4.4"]);

dotenv.config();

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
// Initialize Express
const app = express();
const port = process.env.PORT || 5000;



// CORS Middleware
// Comma separated allowed origins, e.g. "http://localhost:3000,https://pizzahub.vercel.app"
const allowedOrigins = (process.env.CLIENT_URL || "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim().replace(/\/$/, ""))
  .filter(Boolean);

console.log("Allowed CORS Origins:", allowedOrigins);

app.use(
  cors({
    origin: (origin, callback) => {
      console.log("Incoming Request Origin:", origin);

      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      console.error("Blocked CORS Origin:", origin);
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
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

  // Duplicate transaction আটকাতে unique index
  await transactionsCollection.createIndex(
    { stripeSessionId: 1 },
    { unique: true },
  );

  // Stripe subscription থেকে period end বের করা
  const getPeriodEnd = (subscription) => {
    const seconds =
      subscription.items?.data?.[0]?.current_period_end ??
      subscription.current_period_end;

    return seconds ? new Date(seconds * 1000) : null;
  };

  // Webhook ও Verify API, দুটোই এই function ব্যবহার করবে
  const activatePremium = async (session) => {
    if (
      session.status !== "complete" ||
      session.payment_status !== "paid" ||
      session.mode !== "subscription" ||
      !session.subscription
    ) {
      return { ok: false };
    }

    const vendorId = session.metadata?.userId;

    if (!ObjectId.isValid(vendorId)) {
      return { ok: false };
    }

    let expiresAt = null;

    if (session.subscription) {
      const subscription = await stripe.subscriptions.retrieve(
        session.subscription,
      );
      expiresAt = getPeriodEnd(subscription);
    }

    // 1. User কে Premium করা (বারবার চালালেও সমস্যা নেই)
    const updateResult = await usersCollection.updateOne(
      { _id: new ObjectId(vendorId), role: "vendor" },
      {
        $set: {
          subscriptionPlan: "premium",
          subscriptionExpiresAt: expiresAt,
        },
      },
    );

    if (updateResult.matchedCount === 0) {
      return { ok: false };
    }

    // 2. Transaction save করা
    try {
      await transactionsCollection.insertOne({
        vendorId,
        plan: "premium",
        amount: (session.amount_total ?? 0) / 100,
        currency: session.currency,
        stripeSessionId: session.id,
        stripeSubscriptionId: session.subscription || null,
        status: "paid",
        createdAt: new Date(),
      });
    } catch (error) {
      if (error.code === 11000) {
        return { ok: true, already: true };
      }
      throw error;
    }

    return { ok: true };
  };

  // Stripe Webhook (raw body লাগে)
  app.post(
    "/webhooks/stripe",
    express.raw({ type: "application/json" }),
    async (req, res) => {
      let event;

      try {
        event = stripe.webhooks.constructEvent(
          req.body,
          req.headers["stripe-signature"],
          process.env.STRIPE_WEBHOOK_SECRET,
        );
      } catch (error) {
        console.error("Webhook Signature Error:", error.message);
        return res.status(400).send("Webhook Error");
      }

      try {
        // Payment সফল হলে Premium চালু
        if (event.type === "checkout.session.completed") {
          await activatePremium(event.data.object);
        }

        // Renewal বা পরিবর্তনে expiry আপডেট
        if (event.type === "customer.subscription.updated") {
          const subscription = event.data.object;
          const userId = subscription.metadata?.userId;

          if (ObjectId.isValid(userId)) {
            await usersCollection.updateOne(
              { _id: new ObjectId(userId) },
              { $set: { subscriptionExpiresAt: getPeriodEnd(subscription) } },
            );
          }
        }

        // Cancel বা expire হলে Free এ ফেরত
        if (event.type === "customer.subscription.deleted") {
          const userId = event.data.object.metadata?.userId;

          if (ObjectId.isValid(userId)) {
            await usersCollection.updateOne(
              { _id: new ObjectId(userId) },
              {
                $set: { subscriptionPlan: "free" },
                $unset: { subscriptionExpiresAt: "" },
              },
            );
          }
        }

        res.send({ received: true });
      } catch (error) {
        console.error("Webhook Handler Error:", error);
        res.status(500).send("Webhook handler failed");
      }
    },
  );

  // JSON Middleware (must stay after the Stripe webhook route)
  app.use(express.json());

  // JWT Public Key
  const JWKS = createRemoteJWKSet(new URL(process.env.AUTH_JWKS_URL));

  // JWT Authentication Middleware
  const verifyJWT = async (req, res, next) => {
    try {
      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).send({
          success: false,
          message: "Please provide a valid JWT token.",
        });
      }

      const token = authHeader.split(" ")[1];

      // Verify JWT Signature and Claims
      const { payload } = await jwtVerify(token, JWKS, {
        issuer: process.env.AUTH_ISSUER,
        audience: process.env.AUTH_AUDIENCE,
      });

      if (!payload.sub || !ObjectId.isValid(payload.sub)) {
        return res.status(401).send({
          success: false,
          message: "Invalid user token.",
        });
      }

      // Get Latest User Information
      const user = await usersCollection.findOne({
        _id: new ObjectId(payload.sub),
      });

      if (!user) {
        return res.status(401).send({
          success: false,
          message: "User not found.",
        });
      }

      if (user.isBlocked) {
        return res.status(403).send({
          success: false,
          message: "Your account has been blocked.",
        });
      }

      // Premium expired? (webhook missed or cancelled) -> downgrade to Free.
      // 1 day grace so a late renewal webhook does not downgrade by mistake.
      const GRACE_MS = 24 * 60 * 60 * 1000;

      if (
        user.role === "vendor" &&
        user.subscriptionPlan === "premium" &&
        user.subscriptionExpiresAt &&
        new Date(user.subscriptionExpiresAt).getTime() + GRACE_MS < Date.now()
      ) {
        await usersCollection.updateOne(
          { _id: user._id },
          {
            $set: { subscriptionPlan: "free", updatedAt: new Date() },
            $unset: { subscriptionExpiresAt: "" },
          },
        );

        user.subscriptionPlan = "free";
        delete user.subscriptionExpiresAt;
      }

      // Attach User Information
      req.user = {
        ...user,
        id: user._id.toString(),
      };

      next();
    } catch (error) {
      console.error("JWT Authentication Error:", error.message);

      return res.status(401).send({
        success: false,
        message: "Invalid or expired JWT token.",
      });
    }
  };

  // Authentication Middleware
  const verifyUser = verifyJWT;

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
        price === undefined ||
        price === null ||
        price === "" ||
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

      // Check Free Plan menu item limit
      const subscriptionPlan = req.user.subscriptionPlan || "free";

      if (subscriptionPlan !== "premium") {
        const totalMenuItems = await menuCollection.countDocuments({
          vendorId: req.user.id,
          status: { $in: ["pending", "approved"] },
        });

        if (totalMenuItems >= 3) {
          return res.status(403).send({
            success: false,
            code: "PREMIUM_REQUIRED",
            upgradeRequired: true,
            message:
              "You have reached the Free plan limit of 3 menu items. Upgrade to Premium to add more items.",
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

      return res.status(201).send({
        success: true,
        message: "Pizza added successfully! Waiting for admin approval.",
        insertedId: result.insertedId,
      });
    } catch (error) {
      console.error("Create Menu Error:", error);

      return res.status(500).send({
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

        // Free plan: re-activating an item must respect the 3 active item limit
        if (
          availability === "active" &&
          req.user.subscriptionPlan !== "premium"
        ) {
          const activeItems = await menuCollection.countDocuments({
            vendorId: req.user.id,
            status: "approved",
            availability: "active",
            _id: { $ne: new ObjectId(id) },
          });

          if (activeItems >= 3) {
            return res.status(403).send({
              success: false,
              message:
                "Free plan allows only 3 active menu items. Upgrade to Premium.",
            });
          }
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
  // Shared ImgBB Upload Handler
  const handleImageUpload = async (req, res) => {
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
  };

  // Menu image upload (vendors only)
  app.post(
    "/menu/upload-image",
    verifyUser,
    verifyVendor,
    upload.single("image"),
    handleImageUpload,
  );

  // Profile image upload (any logged-in user)
  app.post(
    "/profile/upload-image",
    verifyUser,
    upload.single("image"),
    handleImageUpload,
  );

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

  // Approve or Reject Menu Item (works for pending and published items)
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

        // Update only if the status is actually changing
        const result = await menuCollection.updateOne(
          {
            _id: new ObjectId(id),
            status: { $ne: status },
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
            message: `Menu item not found or already ${status}.`,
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

  // Approve or Reject Menu Item (Admin)
  app.patch(
    "/admin/menu/:id/status",
    verifyUser,
    verifyAdmin,
    async (req, res) => {
      try {
        const { id } = req.params;
        const { status } = req.body;

        // 1. Validate MongoDB ObjectId
        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item ID.",
          });
        }

        // 2. Validate status
        if (!["approved", "rejected"].includes(status)) {
          return res.status(400).send({
            success: false,
            message: "Status must be approved or rejected.",
          });
        }

        const menuItemId = new ObjectId(id);

        // 3. Find menu item
        const menuItem = await menuCollection.findOne({
          _id: menuItemId,
        });

        if (!menuItem) {
          return res.status(404).send({
            success: false,
            message: "Menu item not found.",
          });
        }

        // 4. Check vendor's current account and subscription
        if (status === "approved" && menuItem.availability === "active") {
          if (!menuItem.vendorId || !ObjectId.isValid(menuItem.vendorId)) {
            return res.status(400).send({
              success: false,
              message: "Invalid vendor information.",
            });
          }

          const vendor = await usersCollection.findOne({
            _id: new ObjectId(menuItem.vendorId),
            role: "vendor",
          });

          if (!vendor) {
            return res.status(404).send({
              success: false,
              message: "Vendor account not found.",
            });
          }

          // 5. Check whether Premium subscription is active
          const GRACE_MS = 24 * 60 * 60 * 1000;

          const isPremium =
            vendor.subscriptionPlan === "premium" &&
            (!vendor.subscriptionExpiresAt ||
              new Date(vendor.subscriptionExpiresAt).getTime() + GRACE_MS >
                Date.now());

          // 6. Enforce Free plan's 3 active menu item limit
          if (!isPremium) {
            const activeItems = await menuCollection.countDocuments({
              vendorId: menuItem.vendorId,
              status: "approved",
              availability: "active",
              _id: { $ne: menuItemId },
            });

            if (activeItems >= 3) {
              return res.status(403).send({
                success: false,
                message:
                  "This vendor has reached the Free plan limit of 3 active menu items. The vendor must upgrade to Premium before this item can be approved.",
              });
            }
          }
        }

        // 7. Update menu item status
        const result = await menuCollection.updateOne(
          {
            _id: menuItemId,
            status: { $ne: status },
          },
          {
            $set: {
              status,
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(409).send({
            success: false,
            message: `Menu item is already ${status}.`,
          });
        }

        return res.status(200).send({
          success: true,
          message: `Menu item ${status} successfully.`,
        });
      } catch (error) {
        console.error("Update Menu Status Error:", error);

        return res.status(500).send({
          success: false,
          message: "Failed to update menu item status.",
        });
      }
    },
  );

  // Query: search, category, location, sort, limit, featured
  // Example: /menu?search=pepperoni&category=Meat%20Lovers&sort=price_asc
  // Featured: /menu?featured=true&limit=6  (Premium vendors first)
  app.get("/menu", async (req, res) => {
    try {
      const search = String(req.query.search || "")
        .trim()
        .slice(0, 100);
      const category = String(req.query.category || "").trim();
      const location = String(req.query.location || "").trim();
      const sort = String(req.query.sort || "newest");
      const featured = req.query.featured === "true";
      const limit = Math.min(parseInt(req.query.limit, 10) || 0, 100);

      // Only approved and active items are public
      const baseFilter = { status: "approved", availability: "active" };

      // Vendors with an active Premium subscription (1 day grace)
      const GRACE_MS = 24 * 60 * 60 * 1000;
      const premiumVendors = await usersCollection
        .find(
          {
            role: "vendor",
            subscriptionPlan: "premium",
            $or: [
              { subscriptionExpiresAt: { $exists: false } },
              { subscriptionExpiresAt: null },
              {
                subscriptionExpiresAt: { $gt: new Date(Date.now() - GRACE_MS) },
              },
            ],
          },
          { projection: { _id: 1 } },
        )
        .toArray();

      const premiumIds = premiumVendors.map((vendor) => vendor._id.toString());
      const premiumSet = new Set(premiumIds);

      const withPremiumFlag = (items) =>
        items.map((item) => ({
          ...item,
          vendorIsPremium: premiumSet.has(item.vendorId),
        }));

      // Homepage featured items: Premium vendors first, then the newest others
      if (featured) {
        const size = limit || 6;

        let items = await menuCollection
          .find({ ...baseFilter, vendorId: { $in: premiumIds } })
          .sort({ createdAt: -1, _id: -1 })
          .limit(size)
          .toArray();

        if (items.length < size) {
          const others = await menuCollection
            .find({ ...baseFilter, vendorId: { $nin: premiumIds } })
            .sort({ createdAt: -1, _id: -1 })
            .limit(size - items.length)
            .toArray();

          items = [...items, ...others];
        }

        return res.status(200).send({
          success: true,
          total: items.length,
          locations: [],
          menuItems: withPremiumFlag(items),
        });
      }

      // Normal menu: search, filter, sort
      const filter = { ...baseFilter };

      if (category && category !== "All") filter.category = category;
      if (location && location !== "All") filter.location = location;

      if (search) {
        // Escape regex characters so user input cannot break the query
        const pattern = new RegExp(
          search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
          "i",
        );
        filter.$or = [
          { itemName: pattern },
          { description: pattern },
          { vendorName: pattern },
        ];
      }

      const sortOptions = {
        newest: { createdAt: -1, _id: -1 },
        oldest: { createdAt: 1, _id: 1 },
        price_asc: { price: 1, _id: 1 },
        price_desc: { price: -1, _id: 1 },
      };

      let query = menuCollection
        .find(filter)
        .sort(sortOptions[sort] || sortOptions.newest);

      if (limit > 0) query = query.limit(limit);

      const [menuItems, locations] = await Promise.all([
        query.toArray(),
        menuCollection.distinct("location", baseFilter),
      ]);

      res.status(200).send({
        success: true,
        total: menuItems.length,
        locations: locations.filter(Boolean).sort(),
        menuItems: withPremiumFlag(menuItems),
      });
    } catch (error) {
      console.error("Get All Menu Error:", error);
      res
        .status(500)
        .send({ success: false, message: "Failed to fetch menu items." });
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

  // Active Premium vendor এর ID set (menu card এর badge এর জন্য)
  const getPremiumVendorIdSet = async () => {
    const GRACE_MS = 24 * 60 * 60 * 1000;

    const vendors = await usersCollection
      .find(
        {
          role: "vendor",
          subscriptionPlan: "premium",
          $or: [
            { subscriptionExpiresAt: { $exists: false } },
            { subscriptionExpiresAt: null },
            { subscriptionExpiresAt: { $gt: new Date(Date.now() - GRACE_MS) } },
          ],
        },
        { projection: { _id: 1 } },
      )
      .toArray();

    return new Set(vendors.map((vendor) => vendor._id.toString()));
  };

  const getFavoriteIdList = async (userId) => {
    const user = await usersCollection.findOne(
      { _id: new ObjectId(userId) },
      { projection: { favorites: 1 } },
    );

    return (user?.favorites || []).filter((id) => ObjectId.isValid(id));
  };

  // Favorite item এর ID গুলো (heart এর অবস্থা দেখানোর জন্য)
  app.get("/favorites/ids", verifyUser, verifyCustomer, async (req, res) => {
    try {
      const ids = await getFavoriteIdList(req.user.id);

      res.status(200).send({ success: true, ids });
    } catch (error) {
      console.error("Get Favorite IDs Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch favorites.",
      });
    }
  });

  // Favorite item গুলো (শুধু approved ও active)
  app.get("/favorites", verifyUser, verifyCustomer, async (req, res) => {
    try {
      const ids = await getFavoriteIdList(req.user.id);

      const items = ids.length
        ? await menuCollection
            .find({
              _id: { $in: ids.map((id) => new ObjectId(id)) },
              status: "approved",
              availability: "active",
            })
            .sort({ createdAt: -1, _id: -1 })
            .toArray()
        : [];

      const premiumSet = await getPremiumVendorIdSet();

      res.status(200).send({
        success: true,
        total: items.length,
        menuItems: items.map((item) => ({
          ...item,
          vendorIsPremium: premiumSet.has(item.vendorId),
        })),
      });
    } catch (error) {
      console.error("Get Favorites Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch favorites.",
      });
    }
  });

  // Favorite এ যোগ করা
  app.post(
    "/favorites/:itemId",
    verifyUser,
    verifyCustomer,
    async (req, res) => {
      try {
        const { itemId } = req.params;

        if (!ObjectId.isValid(itemId)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item ID.",
          });
        }

        const item = await menuCollection.findOne(
          {
            _id: new ObjectId(itemId),
            status: "approved",
            availability: "active",
          },
          { projection: { _id: 1 } },
        );

        if (!item) {
          return res.status(404).send({
            success: false,
            message: "Menu item not found.",
          });
        }

        await usersCollection.updateOne(
          { _id: new ObjectId(req.user.id) },
          { $addToSet: { favorites: itemId } },
        );

        res.status(200).send({ success: true, message: "Added to favorites." });
      } catch (error) {
        console.error("Add Favorite Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to add to favorites.",
        });
      }
    },
  );

  // Favorite থেকে সরানো
  app.delete(
    "/favorites/:itemId",
    verifyUser,
    verifyCustomer,
    async (req, res) => {
      try {
        const { itemId } = req.params;

        if (!ObjectId.isValid(itemId)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item ID.",
          });
        }

        await usersCollection.updateOne(
          { _id: new ObjectId(req.user.id) },
          { $pull: { favorites: itemId } },
        );

        res.status(200).send({
          success: true,
          message: "Removed from favorites.",
        });
      } catch (error) {
        console.error("Remove Favorite Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to remove from favorites.",
        });
      }
    },
  );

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

      // অতীতের তারিখ আটকানো
      const todayString = new Date().toISOString().slice(0, 10);

      if (deliveryDate < todayString) {
        return res.status(400).send({
          success: false,
          message: "Delivery date cannot be in the past.",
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
          availability: "active",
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

  // Get All Users for Admin (admins are not listed)
  app.get("/admin/users", verifyUser, verifyAdmin, async (req, res) => {
    try {
      const users = await usersCollection
        .find(
          { role: { $in: ["customer", "vendor"] } },
          {
            projection: {
              name: 1,
              email: 1,
              image: 1,
              role: 1,
              isBlocked: 1,
              businessName: 1,
              subscriptionPlan: 1,
              subscriptionExpiresAt: 1,
              createdAt: 1,
            },
          },
        )
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        total: users.length,
        users,
      });
    } catch (error) {
      console.error("Admin Get Users Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch users.",
      });
    }
  });

  // Block or Unblock User
  app.patch(
    "/admin/users/:id/block",
    verifyUser,
    verifyAdmin,
    async (req, res) => {
      try {
        const { id } = req.params;
        const { isBlocked } = req.body;

        if (!ObjectId.isValid(id)) {
          return res.status(400).send({
            success: false,
            message: "Invalid user ID.",
          });
        }

        if (typeof isBlocked !== "boolean") {
          return res.status(400).send({
            success: false,
            message: "isBlocked must be true or false.",
          });
        }

        if (id === req.user.id) {
          return res.status(400).send({
            success: false,
            message: "You cannot block your own account.",
          });
        }

        // Only customers and vendors can be blocked
        const result = await usersCollection.updateOne(
          {
            _id: new ObjectId(id),
            role: { $in: ["customer", "vendor"] },
          },
          {
            $set: {
              isBlocked,
              updatedAt: new Date(),
            },
          },
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({
            success: false,
            message: "User not found.",
          });
        }

        res.status(200).send({
          success: true,
          message: isBlocked
            ? "User blocked successfully."
            : "User unblocked successfully.",
        });
      } catch (error) {
        console.error("Block User Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to update user status.",
        });
      }
    },
  );

  // Admin Dashboard Overview Stats
  app.get("/admin/stats", verifyUser, verifyAdmin, async (req, res) => {
    try {
      const [
        totalVendors,
        totalCustomers,
        totalMenuItems,
        pendingMenuItems,
        totalTransactions,
        recentUsers,
        pendingItems,
      ] = await Promise.all([
        usersCollection.countDocuments({ role: "vendor" }),
        usersCollection.countDocuments({ role: "customer" }),
        menuCollection.countDocuments({}),
        menuCollection.countDocuments({ status: "pending" }),
        transactionsCollection.countDocuments({}),

        usersCollection
          .find(
            { role: { $in: ["customer", "vendor"] } },
            {
              projection: {
                name: 1,
                email: 1,
                role: 1,
                isBlocked: 1,
                createdAt: 1,
              },
            },
          )
          .sort({ createdAt: -1 })
          .limit(5)
          .toArray(),

        menuCollection
          .find(
            { status: "pending" },
            {
              projection: {
                itemName: 1,
                vendorName: 1,
                category: 1,
                price: 1,
                createdAt: 1,
              },
            },
          )
          .sort({ createdAt: -1 })
          .limit(5)
          .toArray(),
      ]);

      res.status(200).send({
        success: true,
        stats: {
          totalUsers: totalVendors + totalCustomers,
          totalVendors,
          totalCustomers,
          totalMenuItems,
          pendingMenuItems,
          totalTransactions,
        },
        recentUsers,
        pendingItems,
      });
    } catch (error) {
      console.error("Admin Stats Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to load dashboard statistics.",
      });
    }
  });

  // Get All Transactions for Admin (read-only, no edit or delete routes)
  app.get("/admin/transactions", verifyUser, verifyAdmin, async (req, res) => {
    try {
      const transactions = await transactionsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();

      // Collect valid vendor IDs
      const vendorIds = [
        ...new Set(
          transactions
            .map((transaction) => String(transaction.vendorId))
            .filter((id) => ObjectId.isValid(id)),
        ),
      ];

      // Fetch all vendors in one query
      const vendors = vendorIds.length
        ? await usersCollection
            .find(
              { _id: { $in: vendorIds.map((id) => new ObjectId(id)) } },
              {
                projection: {
                  name: 1,
                  email: 1,
                  image: 1,
                  businessName: 1,
                },
              },
            )
            .toArray()
        : [];

      const vendorMap = new Map(
        vendors.map((vendor) => [vendor._id.toString(), vendor]),
      );

      const transactionsWithVendor = transactions.map((transaction) => {
        const vendor = vendorMap.get(String(transaction.vendorId));

        return {
          ...transaction,
          vendor: vendor
            ? {
                name: vendor.name,
                email: vendor.email,
                image: vendor.image,
                businessName: vendor.businessName,
              }
            : null,
        };
      });

      res.status(200).send({
        success: true,
        total: transactionsWithVendor.length,
        transactions: transactionsWithVendor,
      });
    } catch (error) {
      console.error("Admin Get Transactions Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to fetch transactions.",
      });
    }
  });

  // Payment Verify (success পেজ থেকে call হয়)
  app.post(
    "/payments/checkout-verify",
    verifyUser,
    verifyVendor,
    async (req, res) => {
      try {
        const { sessionId } = req.body;

        if (!sessionId) {
          return res.status(400).send({
            success: false,
            message: "Session ID is required.",
          });
        }

        const session = await stripe.checkout.sessions.retrieve(sessionId);

        // এই session কি বর্তমান logged-in vendor এর?
        if (session.metadata?.userId !== req.user.id) {
          return res.status(403).send({
            success: false,
            message: "This payment does not belong to you.",
          });
        }

        const result = await activatePremium(session);

        if (!result.ok) {
          return res.status(400).send({
            success: false,
            message: "Payment verification failed.",
          });
        }

        // Receipt এর জন্য saved transaction আনা
        const transaction = await transactionsCollection.findOne({
          stripeSessionId: session.id,
        });

        // Payment এর পরে আপডেট হওয়া expiry date
        const updatedVendor = await usersCollection.findOne(
          { _id: new ObjectId(req.user.id) },
          { projection: { subscriptionExpiresAt: 1 } },
        );

        res.status(200).send({
          success: true,
          already: result.already || false,
          expiresAt: updatedVendor?.subscriptionExpiresAt || null,
          transaction: transaction
            ? {
                transactionId: transaction.stripeSessionId,
                subscriptionId: transaction.stripeSubscriptionId,
                plan: transaction.plan,
                amount: transaction.amount,
                currency: transaction.currency,
                status: transaction.status,
                createdAt: transaction.createdAt,
              }
            : null,
          vendor: {
            name: req.user.name,
            businessName: req.user.businessName,
            email: req.user.email,
          },
        });
      } catch (error) {
        console.error("Checkout Verify Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to verify payment.",
        });
      }
    },
  );

  // Latest Stripe subscription ID of a vendor
  const getVendorSubscriptionId = async (vendorId) => {
    const transaction = await transactionsCollection.findOne(
      { vendorId, stripeSubscriptionId: { $ne: null } },
      { sort: { createdAt: -1 } },
    );

    return transaction?.stripeSubscriptionId || null;
  };

  // Get Subscription Details
  app.get(
    "/vendor/subscription",
    verifyUser,
    verifyVendor,
    async (req, res) => {
      try {
        const plan = req.user.subscriptionPlan || "free";
        let expiresAt = req.user.subscriptionExpiresAt || null;
        let cancelAtPeriodEnd = false;

        if (plan === "premium") {
          const subscriptionId = await getVendorSubscriptionId(req.user.id);

          if (subscriptionId) {
            try {
              const subscription =
                await stripe.subscriptions.retrieve(subscriptionId);

              cancelAtPeriodEnd =
                subscription.cancel_at_period_end || !!subscription.cancel_at;

              expiresAt = getPeriodEnd(subscription) || expiresAt;
            } catch (stripeError) {
              console.error("Retrieve Subscription Error:", stripeError);
            }
          }
        }

        res.status(200).send({
          success: true,
          subscription: {
            plan,
            expiresAt,
            cancelAtPeriodEnd,
          },
        });
      } catch (error) {
        console.error("Get Subscription Error:", error);

        res.status(500).send({
          success: false,
          message: "Failed to load subscription.",
        });
      }
    },
  );

  // Cancel (or resume) auto-renewal. Premium stays until the period ends.
  const updateCancelAtPeriodEnd = (cancel) => async (req, res) => {
    try {
      if (req.user.subscriptionPlan !== "premium") {
        return res.status(400).send({
          success: false,
          message: "You do not have an active Premium subscription.",
        });
      }

      const subscriptionId = await getVendorSubscriptionId(req.user.id);

      if (!subscriptionId) {
        return res.status(404).send({
          success: false,
          message: "Subscription not found.",
        });
      }

      const subscription = await stripe.subscriptions.retrieve(subscriptionId);

      // Ownership check: only the vendor who paid can change it
      if (subscription.metadata?.userId !== req.user.id) {
        return res.status(403).send({
          success: false,
          message: "This subscription does not belong to you.",
        });
      }

      if (subscription.status === "canceled") {
        return res.status(400).send({
          success: false,
          message: "This subscription has already ended.",
        });
      }

      const updated = await stripe.subscriptions.update(subscriptionId, {
        cancel_at_period_end: cancel,
      });

      res.status(200).send({
        success: true,
        message: cancel
          ? "Auto-renewal turned off. Premium stays active until the period ends."
          : "Auto-renewal turned back on.",
        expiresAt: getPeriodEnd(updated),
        cancelAtPeriodEnd: cancel,
      });
    } catch (error) {
      console.error("Update Subscription Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to update subscription.",
      });
    }
  };

  app.post(
    "/vendor/subscription/cancel",
    verifyUser,
    verifyVendor,
    updateCancelAtPeriodEnd(true),
  );

  app.post(
    "/vendor/subscription/resume",
    verifyUser,
    verifyVendor,
    updateCancelAtPeriodEnd(false),
  );

  // Upload Error Handler
  app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
      return res.status(400).send({
        success: false,
        message:
          error.code === "LIMIT_FILE_SIZE"
            ? "Image must be smaller than 5MB."
            : error.message,
      });
    }

    next(error);
  });

  // Start Server (Vercel e nijer server chalay, tai listen lagbe na)
  if (!process.env.VERCEL) {
    app.listen(port, () => {
      console.log(`PizzaHub Server running on port ${port}`);
    });
  }
} catch (error) {
  console.error("Server Connection Error:", error);
}

export default app;
