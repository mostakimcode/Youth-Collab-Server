import "dotenv/config";
import express from "express";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
const port = process.env.PORT || 8000;
const databaseName = process.env.MONGODB_DATABASE || "youthcollab";
const clientUrl = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");

app.use(cors({
  origin(origin, callback) {
    const allowedOrigins = new Set([clientUrl, "http://localhost:3000"]);
    if (!origin || allowedOrigins.has(origin)) return callback(null, true);
    return callback(new Error("This website is not allowed to access the API."));
  },
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));
app.use(express.json({ limit: "1mb" }));

let mongoClient;
let mongoClientPromise;
let indexesPromise;

async function getCollections() {
  if (!process.env.MONGODB_URI) {
    throw new Error("MONGODB_URI is missing from the server environment.");
  }

  if (!mongoClientPromise) {
    mongoClient = new MongoClient(process.env.MONGODB_URI, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 10000,
    });
    mongoClientPromise = mongoClient.connect();
  }

  const connectedClient = await mongoClientPromise;
  const db = connectedClient.db(databaseName);
  const events = db.collection("events");
  const eventJoins = db.collection("eventJoins");

  if (!indexesPromise) {
    indexesPromise = Promise.all([
      events.createIndex({ eventDate: 1 }),
      events.createIndex({ createdById: 1, eventDate: 1 }),
      eventJoins.createIndex({ eventId: 1, userId: 1 }, { unique: true }),
      eventJoins.createIndex({ userId: 1, joinedAt: -1 }),
    ]);
  }
  await indexesPromise;

  return { events, eventJoins };
}

// Better Auth's JWT plugin publishes the public signing keys at /api/auth/jwks.
let remoteJwks;
function getJwks() {
  if (!remoteJwks) {
    remoteJwks = createRemoteJWKSet(new URL(`${clientUrl}/api/auth/jwks`));
  }
  return remoteJwks;
}

const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Please sign in to continue." });
  }

  const token = authHeader.slice(7).trim();
  if (!token) return res.status(401).json({ message: "Authentication token is missing." });

  try {
    const { payload } = await jwtVerify(token, getJwks(), {
      issuer: clientUrl,
      audience: clientUrl,
    });

    if (!payload.id || !payload.email) {
      return res.status(401).json({ message: "Your session does not contain a valid user." });
    }

    req.user = {
      id: String(payload.id),
      email: String(payload.email),
      name: String(payload.name || "YouthCollab member"),
      image: payload.image ? String(payload.image) : "",
    };
    next();
  } catch (error) {
    console.warn("JWT verification failed:", error.code || error.message);
    return res.status(401).json({ message: "Your session is invalid or has expired. Please sign in again." });
  }
};

function isValidObjectId(id) {
  return ObjectId.isValid(id) && String(new ObjectId(id)) === id;
}

function validImageUrl(value) {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

const allowedEventTypes = new Set([
  "Cleanup",
  "Plantation",
  "Donation",
  "Education",
  "Food Distribution",
  "Health Camp",
  "Animal Welfare",
  "Other",
]);

function validateEvent(body) {
  const errors = {};
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const description = typeof body.description === "string" ? body.description.trim() : "";
  const eventType = typeof body.eventType === "string" ? body.eventType : "";
  const imageUrl = typeof body.imageUrl === "string" ? body.imageUrl.trim() : "";
  const location = typeof body.location === "string" ? body.location.trim() : "";
  const dateText = typeof body.eventDate === "string" ? body.eventDate : "";
  const eventDate = /^\d{4}-\d{2}-\d{2}$/.test(dateText)
    ? new Date(`${dateText}T00:00:00.000Z`)
    : new Date("invalid");

  if (title.length < 5 || title.length > 100) errors.title = "Title must contain 5 to 100 characters.";
  if (description.length < 20 || description.length > 1500) errors.description = "Description must contain 20 to 1500 characters.";
  if (!allowedEventTypes.has(eventType)) errors.eventType = "Choose a valid event type.";
  if (!validImageUrl(imageUrl)) errors.imageUrl = "A valid HTTP or HTTPS image URL is required.";
  if (location.length < 3 || location.length > 160) errors.location = "Location must contain 3 to 160 characters.";
  if (Number.isNaN(eventDate.getTime()) || eventDate <= new Date()) errors.eventDate = "The event date must be in the future.";

  if (Object.keys(errors).length) return { errors };
  return {
    value: {
      title,
      description,
      eventType,
      imageUrl,
      location,
      eventDate,
    },
  };
}

async function addJoinedCount(event, eventJoins) {
  const joinedCount = await eventJoins.countDocuments({ eventId: event._id });
  return { ...event, joinedCount };
}

app.get("/", (req, res) => {
  res.json({ message: "YouthCollab API is running." });
});

// Public: only events with a future date are returned. The home page passes limit=6.
app.get("/events", async (req, res) => {
  try {
    const { events, eventJoins } = await getCollections();
    const query = { eventDate: { $gt: new Date() } };
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const hasLimit = Number.isFinite(requestedLimit) && requestedLimit > 0;
    const cursor = events.find(query).sort({ eventDate: 1 });
    if (hasLimit) cursor.limit(Math.min(requestedLimit, 50));
    const foundEvents = await cursor.toArray();
    const result = await Promise.all(foundEvents.map((event) => addJoinedCount(event, eventJoins)));
    res.json({ events: result });
  } catch (error) {
    console.error("GET /events failed:", error);
    res.status(500).json({ message: "Unable to load upcoming events." });
  }
});

// Private: user identity and email are taken from the verified JWT, not request body data.
app.post("/events", verifyToken, async (req, res) => {
  try {
    const checked = validateEvent(req.body);
    if (checked.errors) return res.status(400).json({ message: "Please check the event information.", errors: checked.errors });

    const { events } = await getCollections();
    const now = new Date();
    const event = {
      ...checked.value,
      createdById: req.user.id,
      createdByEmail: req.user.email,
      createdByName: req.user.name,
      createdByImage: req.user.image,
      createdAt: now,
      updatedAt: now,
    };
    const result = await events.insertOne(event);
    res.status(201).json({ message: "Event created successfully.", event: { ...event, _id: result.insertedId, joinedCount: 0 } });
  } catch (error) {
    console.error("POST /events failed:", error);
    res.status(500).json({ message: "Unable to create the event right now." });
  }
});

// Private: every member sees only events they personally created.
app.get("/my-events", verifyToken, async (req, res) => {
  try {
    const { events, eventJoins } = await getCollections();
    const foundEvents = await events.find({ createdById: req.user.id }).sort({ eventDate: 1 }).toArray();
    const result = await Promise.all(foundEvents.map((event) => addJoinedCount(event, eventJoins)));
    res.json({ events: result });
  } catch (error) {
    console.error("GET /my-events failed:", error);
    res.status(500).json({ message: "Unable to load your events." });
  }
});

// Private: check whether the signed-in member has joined a particular event.
app.get("/events/:id/join-status", verifyToken, async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const { eventJoins } = await getCollections();
    const join = await eventJoins.findOne({ eventId: new ObjectId(req.params.id), userId: req.user.id });
    res.json({ joined: Boolean(join) });
  } catch (error) {
    console.error("GET join status failed:", error);
    res.status(500).json({ message: "Unable to check your join status." });
  }
});

// Public event details page. This route intentionally does not require a JWT.
app.get("/events/:id", async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const { events, eventJoins } = await getCollections();
    const event = await events.findOne({ _id: new ObjectId(req.params.id) });
    if (!event) return res.status(404).json({ message: "Event not found." });
    res.json({ event: await addJoinedCount(event, eventJoins) });
  } catch (error) {
    console.error("GET /events/:id failed:", error);
    res.status(500).json({ message: "Unable to load event details." });
  }
});

// Private: only the creator can update their event.
app.put("/events/:id", verifyToken, async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const checked = validateEvent(req.body);
    if (checked.errors) return res.status(400).json({ message: "Please check the event information.", errors: checked.errors });

    const { events, eventJoins } = await getCollections();
    const eventId = new ObjectId(req.params.id);
    const currentEvent = await events.findOne({ _id: eventId });
    if (!currentEvent) return res.status(404).json({ message: "Event not found." });
    if (currentEvent.createdById !== req.user.id) return res.status(403).json({ message: "You can only update events created by your account." });

    const updatedAt = new Date();
    await events.updateOne(
      { _id: eventId, createdById: req.user.id },
      { $set: { ...checked.value, updatedAt } },
    );
    const updatedEvent = await events.findOne({ _id: eventId });
    res.json({ message: "Event updated successfully.", event: await addJoinedCount(updatedEvent, eventJoins) });
  } catch (error) {
    console.error("PUT /events/:id failed:", error);
    res.status(500).json({ message: "Unable to update the event." });
  }
});

// Private: deleting an event also removes its participant records.
app.delete("/events/:id", verifyToken, async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const { events, eventJoins } = await getCollections();
    const eventId = new ObjectId(req.params.id);
    const existingEvent = await events.findOne({ _id: eventId });
    if (!existingEvent) return res.status(404).json({ message: "Event not found." });
    if (existingEvent.createdById !== req.user.id) return res.status(403).json({ message: "You can only delete events created by your account." });

    await events.deleteOne({ _id: eventId, createdById: req.user.id });
    await eventJoins.deleteMany({ eventId });
    res.json({ message: "Event deleted successfully." });
  } catch (error) {
    console.error("DELETE /events/:id failed:", error);
    res.status(500).json({ message: "Unable to delete the event." });
  }
});

// Private: join once. The unique index protects against duplicate joins from simultaneous requests.
app.post("/events/:id/join", verifyToken, async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const { events, eventJoins } = await getCollections();
    const eventId = new ObjectId(req.params.id);
    const event = await events.findOne({ _id: eventId });
    if (!event) return res.status(404).json({ message: "Event not found." });
    if (new Date(event.eventDate) <= new Date()) return res.status(400).json({ message: "This event has already passed." });
    if (event.createdById === req.user.id) return res.status(400).json({ message: "You created this event, so you are already its organiser." });

    try {
      await eventJoins.insertOne({
        eventId,
        userId: req.user.id,
        userEmail: req.user.email,
        userName: req.user.name,
        joinedAt: new Date(),
      });
    } catch (error) {
      if (error.code === 11000) return res.status(409).json({ message: "You have already joined this event." });
      throw error;
    }

    const joinedCount = await eventJoins.countDocuments({ eventId });
    res.status(201).json({ message: "You joined the event successfully.", joinedCount });
  } catch (error) {
    console.error("POST join failed:", error);
    res.status(500).json({ message: "Unable to join this event." });
  }
});

// Private: leave an event that the signed-in member previously joined.
app.delete("/events/:id/join", verifyToken, async (req, res) => {
  if (!isValidObjectId(req.params.id)) return res.status(400).json({ message: "Invalid event ID." });
  try {
    const { eventJoins } = await getCollections();
    const eventId = new ObjectId(req.params.id);
    await eventJoins.deleteOne({ eventId, userId: req.user.id });
    res.json({ message: "You left the event." });
  } catch (error) {
    console.error("DELETE join failed:", error);
    res.status(500).json({ message: "Unable to leave this event." });
  }
});

// Private: joined events are returned in event-date order.
app.get("/joined-events", verifyToken, async (req, res) => {
  try {
    const { events, eventJoins } = await getCollections();
    const joins = await eventJoins.find({ userId: req.user.id }).toArray();
    if (joins.length === 0) return res.json({ events: [] });

    
    const eventIds = joins.map((join) => join.eventId);
    const foundEvents = await events.find({ _id: { $in: eventIds } }).sort({ eventDate: 1 }).toArray();
    const joinedAtById = new Map(joins.map((join) => [String(join.eventId), join.joinedAt]));
    const result = foundEvents.map((event) => ({ ...event, joinedAt: joinedAtById.get(String(event._id)) }));
    res.json({ events: result });
  } catch (error) {
    console.error("GET /joined-events failed:", error);
    res.status(500).json({ message: "Unable to load your joined events." });
  }
});


app.use((req, res) => {
  res.status(404).json({ message: "The requested API route was not found." });
});

app.use((error, req, res, next) => {
  console.error("API error:", error.message);
  if (res.headersSent) return next(error);
  const status = error.message.includes("not allowed to access") ? 403 : 500;
  res.status(status).json({ message: status === 403 ? error.message : "Something went wrong on the server." });
});

// Vercel detects and runs the exported Express application as a Function.
// Locally, use `npm run dev` to start the normal Express listener.
if (!process.env.VERCEL) {
  app.listen(port, () => {
    console.log(`YouthCollab API is running at http://localhost:${port}`);
  });
}

export default app;
